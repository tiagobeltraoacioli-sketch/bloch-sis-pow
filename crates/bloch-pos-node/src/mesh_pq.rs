// SPDX-License-Identifier: AGPL-3.0-or-later

//! Post-quantum authentication and encryption for the devnet TCP mesh
//! (`--mesh-security`).
//!
//! ## Why this exists
//!
//! The devnet mesh in `net.rs` is what the fleet actually runs, and on the
//! wire it is `u32 length ‖ type ‖ payload` in the clear: anything that can
//! reach the port can read every frame, inject frames, and impersonate any
//! peer. Consensus objects are still signed (ML-DSA-65 ‖ Falcon-1024) and
//! checked by every node, so a network attacker cannot forge a block — but it
//! can observe and map the validator set, splice itself into connections, and
//! feed a node frames under someone else's address. The libp2p stack fixes
//! the authentication half with Noise, but its key exchange is X25519 only.
//!
//! This module closes both gaps on the transport the fleet already runs,
//! without a flag day.
//!
//! ## Handshake (version 1)
//!
//! ```text
//! I → R  msg1 = "BPQ1" ‖ 0x01 ‖ network(32) ‖ x25519_i(32) ‖ mlkem768_ek(1184) ‖ nonce_i(32)
//! R → I  msg2 = "BPQ1" ‖ 0x01 ‖ x25519_r(32) ‖ mlkem768_ct(1088) ‖ nonce_r(32)
//!        h    = SHA3-256(DOMAIN ‖ msg1 ‖ msg2)
//!        ikm  = ML-KEM-768 shared secret ‖ X25519 shared secret
//!        keys = HKDF-SHA3-256(salt = h, ikm) → k_i2r, k_r2i
//! R → I  seal(k_r2i): R_pk(ML-DSA-65) ‖ Sign(R_sk, h, ctx = "…/responder")
//! I → R  seal(k_i2r): I_pk(ML-DSA-65) ‖ Sign(I_sk, h, ctx = "…/initiator")
//! ```
//!
//! - **Hybrid key exchange.** The session keys stay secret if *either*
//!   ML-KEM-768 (FIPS 203) or X25519 holds: a harvest-now-decrypt-later
//!   adversary has to break ML-KEM, and a flaw in the young ML-KEM
//!   implementation still leaves classical X25519 in front of it.
//! - **Post-quantum proof of key possession.** Each side signs the transcript
//!   hash with an ML-DSA-65 transport identity, so the session is bound to
//!   the two identities that were presented, and a man in the middle who
//!   substitutes either ephemeral key cannot produce a signature *under the
//!   identity the other side expects*. That last clause carries the whole
//!   property: the handshake proves which key the peer holds, not that the
//!   key is one this node has any reason to trust. A node that expects no
//!   particular identity (no allow-list, no pin) accepts whatever key is
//!   presented, and an on-path party can then complete one handshake with
//!   each side under keys it generated a moment ago. Whether a connection is
//!   *authenticated* is therefore decided by the configuration below, not by
//!   the handshake alone. The two contexts differ, so a responder signature
//!   cannot be reflected back as an initiator one.
//! - **Network binding.** `network` is the genesis id. A node from another
//!   chain (a devnet dialling mainnet by mistake) is refused before any key
//!   material is spent on it.
//! - **Input check on the encapsulation key.** Before it encapsulates, the
//!   responder applies the two checks FIPS 203 section 7.2 requires of an
//!   encapsulation key: its length (fixed by the layout of `msg1`) and the
//!   modulus check (every 12-bit coefficient is below q = 3329, that is, the
//!   key is the canonical encoding of itself). The linked ML-KEM code reduces
//!   such coefficients instead of refusing the key, so the check is made
//!   here ([`mlkem_encapsulation_key_is_canonical`]). No conforming key
//!   generator produces a key that fails it, so a released node is never
//!   refused for it. The initiator's decapsulation key is generated for one
//!   handshake and never stored or loaded, so the decapsulation-key checks
//!   of section 7.3 have nothing to apply to; the ciphertext check of that
//!   section is its length, fixed by the layout of `msg2`.
//! - **Records.** Every frame after the handshake is
//!   `u32 LE ciphertext length ‖ ChaCha20-Poly1305(frame) ‖ tag`, the length
//!   bound as associated data, the nonce a per-direction counter that is
//!   never reused (the connection closes before it could wrap).
//!
//! ## Transport identity
//!
//! `mesh_identity.bin` in the data dir: an ML-DSA-65 key pair created on
//! first start, written private (0600). **It is not a validator key and signs
//! nothing of value** — the same status as libp2p's `p2p_identity.bin`. Its
//! id, `SHA3-256(public key)`, is printed at startup (`mesh security:`).
//! Those ids are what the operator hands to the *other* nodes, in one of two
//! forms:
//!
//! - **Allow-list** (`--mesh-allow <file>`): a set of ids. Any listed id is
//!   accepted on any connection, inbound or outbound. Right for a closed
//!   fleet under one operator; a listed key can stand in for any other
//!   listed node, so the list is only as strong as its weakest member.
//! - **Pin** (`--peers host:port=<id>`): the id this node expects to find at
//!   one dialed address. The dialer checks it before it sends its own
//!   signature and refuses anything else, even an id that is on the
//!   allow-list. A pin is sufficient for its own address: the pinned id
//!   does not also have to be on the allow-list. Each mesh pair dials in
//!   both directions and an inbound connection has no address to pin, so
//!   the pinned ids are also admitted inbound, exactly as if they were on
//!   the allow-list.
//!
//! Once either is configured, every sealed connection must present an id
//! that is pinned or listed. Without an allow-list every `--peers` entry
//! must then carry a pin (the node refuses to start otherwise: an unpinned
//! entry could never be admitted), and a node that only dials in must be
//! put on the allow-list.
//!
//! There is deliberately no trust on first use: a first connection made
//! through an on-path party would pin that party.
//!
//! ## Modes, what each one guarantees, and the rollout
//!
//! - `plain` (default): byte-for-byte the old transport. No encryption, no
//!   authentication. Nothing changes for a node that does not opt in.
//! - `offer`: dials with the handshake and falls back to plain against a peer
//!   that does not speak it; accepts both, telling them apart by the first
//!   four bytes (`"BPQ1"` read as a legacy length is 827 MB, far above
//!   [`crate::codec::MAX_FIELD_LEN`], so a legacy node refuses it and closes,
//!   and no legacy frame can start with it). **Offer is a migration state
//!   and guarantees nothing against an active attacker**, who can still
//!   force plain, exactly as on today's mesh. Sealed connections are
//!   confidential against a passive observer, and an allow-list or pins are
//!   applied to them, but a plain inbound connection bypasses both. The one
//!   firm rule: a dial to a *pinned* address never falls back to plain (a
//!   pin says the peer is upgraded).
//! - `require` with neither allow-list nor pins: **encryption only.**
//!   Handshake or nothing, in both directions, so a passive observer
//!   (including harvest-now-decrypt-later) reads nothing, and a frame cannot
//!   be injected into an established session. But no peer is authenticated:
//!   anything that can reach the port, or sits on the path, can complete the
//!   handshake under a fresh key and read, drop or inject frames as a peer.
//!   The node says so at boot, loudly, and `--mesh-require-authenticated`
//!   turns that warning into a refusal to start.
//! - `require` with `--mesh-allow`: authenticated against the closed set.
//!   Only listed (or pinned) ids get past the handshake in either direction;
//!   an on-path party without a listed key gets nothing. Any listed key is
//!   accepted at any address.
//! - `require` with pins: authenticated per peer. A dialed address is
//!   accepted only under exactly its pinned id; inbound connections only
//!   under a pinned or listed id.
//!
//! - `require` with `--mesh-plain-allow <file>` (staged migration): the file
//!   lists IP addresses, and a peer at one of them is treated exactly as
//!   `offer` treats every peer: the handshake is tried first and a plain
//!   session is accepted when that peer does not speak it. Every other
//!   address gets `require`. The exception is keyed by address because a
//!   plain peer has no identity to key it by; it therefore protects nothing
//!   on the path to a listed address (an active attacker there can strip
//!   the handshake, as under `offer`), and it is refused together with
//!   `--mesh-require-authenticated`. It exists so that the operator's own
//!   nodes can stop accepting plain sessions from everybody while peers
//!   that upgrade on their own schedule stay connected; see
//!   `docs/operations/MESH-SECURITY-REQUIRE-MIGRATION.md`.
//!
//! ## Downgrade resistance
//!
//! There is no negotiation an attacker could steer: one handshake version,
//! one suite, and under `require` no plain path at all. Removing or
//! replacing the dialer's `msg1` (stripping the offer) leaves a `require`
//! listener with bytes that are not a handshake, and it closes; a `require`
//! dialer that gets no valid `msg2` never falls back. Any change to `msg1`
//! or `msg2` in flight changes the transcript hash on one side only, so the
//! two sides derive different keys and the first sealed record fails to
//! open. What `require` alone does not stop is a party that completes a
//! full handshake with each side under its own keys; that takes pins or an
//! allow-list, as described above.
//!
//! Rollout: every node `plain → offer`, one at a time; when every peer of a
//! node is upgraded its connections are already sealed; then
//! `offer → require`, again one at a time; then add pins and/or an
//! allow-list (ids are stable once `mesh_identity.bin` exists, so they can
//! be collected during `offer`), and finally `--mesh-require-authenticated`
//! so a later configuration slip cannot silently drop back to
//! encryption-only.
//!
//! ## What this does not cover
//!
//! - `submit-tx` and the equivocation injector (`net::send_transaction`,
//!   `net::send_block`) still speak plain frames; a `require` node refuses
//!   them. Submit through the JSON-RPC instead.
//! - The libp2p stack keeps its Noise/X25519 handshake.
//! - Traffic analysis: frame sizes and timing are visible.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, Write};
use std::net::{IpAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use hkdf::Hkdf;
use pqcrypto_mldsa::mldsa65;
use pqcrypto_mlkem::mlkem768;
use pqcrypto_traits::kem::{Ciphertext as _, PublicKey as _, SharedSecret as _};
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _, SecretKey as _};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

/// The handshake and record layer of the released node (`0067547f`, what the
/// fleet and the external validators run), kept verbatim so the tests below
/// can put this module on one end of a socket and the released code on the
/// other. It is the file `mesh_pq.rs` of that commit up to its test module:
///
/// ```text
/// git show 0067547f:crates/bloch-pos-node/src/mesh_pq.rs | sed -n '1,1026p' \
///   | diff - crates/bloch-pos-node/src/mesh_pq/released_0067547f.rs
/// ```
///
/// Never edit it. When a later release changes the wire, add that release
/// next to it instead.
#[cfg(test)]
#[allow(dead_code, unused_imports, clippy::all)]
pub(crate) mod released_0067547f;

/// First four bytes of a handshake. Read as a legacy length prefix this is
/// 0x3151_5042 = 827,412,546, which every legacy node refuses.
pub const MAGIC: [u8; 4] = *b"BPQ1";
const VERSION: u8 = 1;
const DOMAIN: &[u8] = b"bloch-mesh-pq/v1";
const CTX_RESPONDER: &[u8] = b"bloch-mesh-pq/v1/responder";
const CTX_INITIATOR: &[u8] = b"bloch-mesh-pq/v1/initiator";
const NONCE_LEN: usize = 32;
const X25519_LEN: usize = 32;
const TAG_LEN: usize = 16;

/// Whole-handshake budget. Generous for a trans-oceanic RTT and an ML-DSA
/// signature on a loaded host; short enough that a peer which connects and
/// says nothing cannot hold a slot for long.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long an `offer` listener waits for the first four bytes before it
/// decides the dialer is a legacy node that has nothing to say yet. A
/// handshaking dialer sends `msg1` immediately after connecting.
const SNIFF_TIMEOUT: Duration = Duration::from_secs(3);

const IDENTITY_FILE: &str = "mesh_identity.bin";
const IDENTITY_MAGIC: &[u8; 12] = b"BLOCHMESHID1";

fn msg1_len() -> usize {
    4 + 1 + 32 + X25519_LEN + mlkem768::public_key_bytes() + NONCE_LEN
}

fn msg2_len() -> usize {
    4 + 1 + X25519_LEN + mlkem768::ciphertext_bytes() + NONCE_LEN
}

fn auth_len() -> usize {
    mldsa65::public_key_bytes() + mldsa65::signature_bytes()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Plain,
    Offer,
    Require,
}

impl Mode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "plain" => Ok(Mode::Plain),
            "offer" => Ok(Mode::Offer),
            "require" => Ok(Mode::Require),
            other => Err(format!("--mesh-security must be `plain`, `offer` or `require`, not `{other}`")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Mode::Plain => "plain",
            Mode::Offer => "offer",
            Mode::Require => "require",
        }
    }
}

/// `SHA3-256` of an ML-DSA-65 transport public key.
pub type PeerId = [u8; 32];

pub fn peer_id(pk: &[u8]) -> PeerId {
    Sha3_256::digest(pk).into()
}

struct Identity {
    pk: mldsa65::PublicKey,
    sk: mldsa65::SecretKey,
    id: PeerId,
}

/// Everything the mesh needs to secure a connection. Built once at startup
/// and shared by every connection thread.
pub struct MeshSecurity {
    mode: Mode,
    network: [u8; 32],
    identity: Option<Identity>,
    allow: Option<HashSet<PeerId>>,
    /// Dialed address (exactly as given in `--peers`) → the only identity
    /// accepted there.
    pins: HashMap<String, PeerId>,
    /// Where the identity was loaded from, for the messages that tell an
    /// operator what to do with that file.
    identity_path: Option<PathBuf>,
    /// `--mesh-plain-allow`: addresses whose peers may still use a plain
    /// session under `require`. Empty unless the operator listed some.
    plain_allow: HashSet<IpAddr>,
    /// Nonces of the handshakes this node is in the middle of, on either
    /// side. A peer that presents this node's own identity is this node
    /// itself exactly when the nonce it sent is one of these; otherwise it
    /// is another node holding a copy of the identity file (review W4-2).
    live_nonces: Mutex<HashSet<[u8; NONCE_LEN]>>,
}

/// Why a peer that presented this node's own identity was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnIdentity {
    /// Both ends of the connection are this node: its own address is in
    /// `--peers`, or the dialed address is routed back to it (a NAT
    /// hairpin). Harmless, and never a connection.
    SelfConnection,
    /// Another node runs with a copy of this node's identity file.
    SharedIdentityFile,
}

#[derive(Debug)]
struct OwnIdentityRefusal {
    kind: OwnIdentity,
    text: String,
}

impl fmt::Display for OwnIdentityRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for OwnIdentityRefusal {}

/// Which own-identity refusal a handshake error is, if it is one.
pub fn own_identity_refusal(e: &io::Error) -> Option<OwnIdentity> {
    e.get_ref()?.downcast_ref::<OwnIdentityRefusal>().map(|refusal| refusal.kind)
}

/// Keeps one handshake's nonce in [`MeshSecurity::live_nonces`] for as long
/// as that handshake runs.
struct LiveNonce<'a> {
    live: &'a Mutex<HashSet<[u8; NONCE_LEN]>>,
    nonce: [u8; NONCE_LEN],
}

impl Drop for LiveNonce<'_> {
    fn drop(&mut self) {
        self.live.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).remove(&self.nonce);
    }
}

/// Split `--peers` entries of the form `host:port=<64 hex id>` into the bare
/// dial addresses (every entry, in order) and the pins. An entry without `=`
/// is an unpinned address, as before.
pub fn split_peer_pins(entries: &[String]) -> Result<(Vec<String>, Vec<(String, PeerId)>), String> {
    let mut addrs = Vec::with_capacity(entries.len());
    let mut pins: Vec<(String, PeerId)> = Vec::new();
    for entry in entries {
        let Some((addr, id)) = entry.split_once('=') else {
            addrs.push(entry.clone());
            continue;
        };
        if addr.is_empty() {
            return Err(format!("--peers entry `{entry}`: no address before `=`"));
        }
        let id: PeerId = crate::codec::unhex(id)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| format!(
                "--peers entry `{entry}`: the pin after `=` must be a mesh identity, 64 hex digits \
                 (the peer prints it at startup as `mesh security: ... identity <id>`)"
            ))?;
        if pins.iter().any(|(a, pinned)| a == addr && *pinned != id) {
            return Err(format!("--peers pins `{addr}` to two different identities"));
        }
        addrs.push(addr.to_string());
        pins.push((addr.to_string(), id));
    }
    Ok((addrs, pins))
}

impl fmt::Debug for MeshSecurity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeshSecurity")
            .field("mode", &self.mode)
            .field("identity", &self.identity.as_ref().map(|i| crate::codec::hex(&i.id)))
            .field("allow", &self.allow.as_ref().map(HashSet::len))
            .field("pins", &self.pins.len())
            .finish()
    }
}

impl MeshSecurity {
    /// The old transport, unchanged.
    pub fn plain() -> Self {
        MeshSecurity {
            mode: Mode::Plain,
            network: [0; 32],
            identity: None,
            allow: None,
            pins: HashMap::new(),
            identity_path: None,
            plain_allow: HashSet::new(),
            live_nonces: Mutex::new(HashSet::new()),
        }
    }

    /// Load (or create) the transport identity under `data_dir`, the
    /// optional allow-list, and the pins for the dialed `peers`. `plain`
    /// loads nothing and creates no file.
    ///
    /// `require_authenticated` (`--mesh-require-authenticated`) refuses any
    /// configuration in which a peer could connect without presenting an
    /// identity this node was told to expect.
    pub fn load(
        mode: Mode,
        network: [u8; 32],
        data_dir: &Path,
        allow_path: Option<&Path>,
        peers: &[String],
        pins: &[(String, PeerId)],
        require_authenticated: bool,
    ) -> io::Result<Self> {
        let refuse = |why: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, why.to_string()));
        if require_authenticated && mode != Mode::Require {
            return refuse(
                "--mesh-require-authenticated needs --mesh-security require: \
                 plain authenticates nothing and offer still accepts plain connections",
            );
        }
        if mode == Mode::Plain {
            if allow_path.is_some() {
                return refuse("--mesh-allow needs --mesh-security offer or require");
            }
            if !pins.is_empty() {
                return refuse("a pinned --peers entry (host:port=<identity>) needs --mesh-security offer or require");
            }
            return Ok(Self::plain());
        }
        let allow = allow_path.map(read_allow_list).transpose()?;
        let pins: HashMap<String, PeerId> = pins.iter().cloned().collect();
        if allow.is_none() && !pins.is_empty() {
            // Once anything is pinned, an identity must be pinned or listed
            // to be admitted, so an unpinned dial could never succeed. Say
            // so at boot instead of refusing that peer forever at runtime.
            if let Some(unpinned) = peers.iter().find(|addr| !pins.contains_key(*addr)) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "--peers pins some peers but not `{unpinned}`, and there is no --mesh-allow: \
                         pin every peer (host:port=<identity>) or list the others in --mesh-allow"
                    ),
                ));
            }
        }
        if require_authenticated && allow.is_none() && pins.is_empty() {
            return refuse(
                "--mesh-require-authenticated: no --mesh-allow and no pinned --peers \
                 (host:port=<identity>), so no peer would be authenticated",
            );
        }
        std::fs::create_dir_all(data_dir)?;
        let identity_path = data_dir.join(IDENTITY_FILE);
        let identity = load_or_create_identity(&identity_path)?;
        Ok(MeshSecurity {
            mode,
            network,
            identity: Some(identity),
            allow,
            pins,
            identity_path: Some(identity_path),
            plain_allow: HashSet::new(),
            live_nonces: Mutex::new(HashSet::new()),
        })
    }

    /// Add the `--mesh-plain-allow` exceptions read from `path`: one IP
    /// address per line, `#` starts a comment. Only meaningful under
    /// `require`. Under `offer` every peer already has the exception, so
    /// the list is read, checked and has no effect: a rollback from
    /// `require` to `offer` is then a change of one word in the argv and
    /// cannot fail on a flag left behind. Refused under `plain`, and
    /// together with `--mesh-require-authenticated`, which promises that no
    /// peer connects without an expected identity.
    pub fn with_plain_allow_file(mut self, path: &Path, require_authenticated: bool) -> io::Result<Self> {
        let refuse = |why: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, why.to_string()));
        if self.mode == Mode::Plain {
            return refuse("--mesh-plain-allow needs --mesh-security require (or offer, where it has no effect)");
        }
        if require_authenticated {
            return refuse(
                "--mesh-plain-allow cannot be combined with --mesh-require-authenticated: a peer on a \
                 plain session presents no identity",
            );
        }
        let text = std::fs::read_to_string(path)?;
        self.plain_allow = parse_plain_allow(&text)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", path.display())))?;
        Ok(self)
    }

    /// Add one plain-session exception, for tests.
    #[cfg(test)]
    pub fn with_plain_allow_ip(mut self, ip: IpAddr) -> Self {
        self.plain_allow.insert(canonical_ip(ip));
        self
    }

    /// True when a peer at `ip` is one of the `--mesh-plain-allow`
    /// exceptions of a `require` node.
    pub fn is_plain_exception(&self, ip: Option<IpAddr>) -> bool {
        self.mode == Mode::Require && ip.is_some_and(|ip| self.plain_allow.contains(&canonical_ip(ip)))
    }

    /// True when this node may run a plain session with a peer at `ip`:
    /// always under `plain` and `offer`, and under `require` only for a
    /// listed exception. An unknown address is never an exception.
    pub fn accepts_plain(&self, ip: Option<IpAddr>) -> bool {
        match self.mode {
            Mode::Plain | Mode::Offer => true,
            Mode::Require => self.is_plain_exception(ip),
        }
    }

    /// An in-memory identity, for tests.
    #[cfg(test)]
    pub fn ephemeral(mode: Mode, network: [u8; 32], allow: Option<HashSet<PeerId>>) -> Self {
        let (pk, sk) = mldsa65::keypair();
        let id = peer_id(pk.as_bytes());
        MeshSecurity {
            mode,
            network,
            identity: Some(Identity { pk, sk, id }),
            allow,
            pins: HashMap::new(),
            identity_path: None,
            plain_allow: HashSet::new(),
            live_nonces: Mutex::new(HashSet::new()),
        }
    }

    /// Pin a dialed address, for tests.
    #[cfg(test)]
    pub fn with_pin(mut self, addr: &str, id: PeerId) -> Self {
        self.pins.insert(addr.to_string(), id);
        self
    }

    /// True when a dial to `addr` must end in exactly one identity. The
    /// `offer` dialer uses it to refuse the plain fallback for such a peer.
    pub fn is_pinned(&self, addr: &str) -> bool {
        self.pins.contains_key(addr)
    }

    /// True when every sealed connection must present an identity this node
    /// was configured to expect (an allow-list, pins, or both).
    fn checks_identities(&self) -> bool {
        self.allow.is_some() || !self.pins.is_empty()
    }

    /// What the operator must be told at every boot, beyond [`Self::summary`].
    /// Empty when the mode delivers what its name suggests.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.mode == Mode::Require && !self.checks_identities() {
            out.push(
                "ENCRYPTION ONLY, PEERS ARE NOT AUTHENTICATED. `--mesh-security require` without \
                 --mesh-allow and without pinned --peers (host:port=<identity>) accepts ANY peer \
                 identity: it stops a passive observer, but anything that can reach the mesh port \
                 or sits on the path can complete the handshake under a fresh key and act as a \
                 peer. Pin the peers or give an allow-list, then add --mesh-require-authenticated \
                 so this state refuses to start instead of warning."
                    .to_string(),
            );
        }
        if self.mode == Mode::Require && !self.plain_allow.is_empty() {
            let mut listed: Vec<String> = self.plain_allow.iter().map(IpAddr::to_string).collect();
            listed.sort();
            out.push(format!(
                "MIGRATION STATE: --mesh-plain-allow lets {} address(es) keep PLAIN sessions ({}). Traffic \
                 with them is neither encrypted nor authenticated, and an active attacker on the path to \
                 them can force plain. Remove each address once its peer completes the handshake (the \
                 node logs it), and the flag once the list is empty.",
                listed.len(),
                listed.join(", "),
            ));
        }
        out
    }

    /// What an operator must be told when the mesh listens on `listen_addr`
    /// in a mode that does not authenticate (review B1/P2). `plain` and
    /// `offer` are legitimate on loopback and during a migration; on a
    /// routable bind they are an open door, and until now the node said
    /// nothing about it. A warning, never a refusal: the fleet's unit files
    /// were written against these defaults.
    pub fn exposure_warning(&self, listen_addr: &str) -> Option<String> {
        let loopback = listen_addr.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        if loopback {
            return None;
        }
        match (&self.identity, self.mode) {
            (_, Mode::Require) => None,
            (Some(_), Mode::Offer) => Some(format!(
                "THE MESH ON {listen_addr} IS NOT LOOPBACK AND `--mesh-security offer` GUARANTEES \
                 NOTHING AGAINST AN ACTIVE ATTACKER: a peer that does not offer the handshake is \
                 served in plain, so anyone on the path can force plain and read or inject \
                 frames. Blocks and votes stay signature-checked; delivery, privacy and peer \
                 identity do not. Move to `--mesh-security require` with pinned peers or \
                 --mesh-allow (docs/operations/MESH-SECURITY-REQUIRE-MIGRATION.md)."
            )),
            _ => Some(format!(
                "THE MESH ON {listen_addr} IS NOT LOOPBACK AND IS PLAIN: no authentication and \
                 no encryption. Anything that can reach the port is a peer: it can read every \
                 block, vote and transaction, inject frames up to the per-source budgets, and \
                 hold inbound slots. Firewall the port to the fleet, or move to \
                 `--mesh-security offer` and then `require` \
                 (docs/operations/MESH-SECURITY-REQUIRE-MIGRATION.md)."
            )),
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    #[cfg(test)]
    pub fn identity_id(&self) -> Option<PeerId> {
        self.identity.as_ref().map(|i| i.id)
    }

    /// One line for the boot log.
    pub fn summary(&self) -> String {
        match (&self.identity, self.mode) {
            (None, _) | (_, Mode::Plain) => {
                "plain (no authentication, no encryption)".to_string()
            }
            (Some(id), mode) => format!(
                "{} (ML-KEM-768+X25519, ML-DSA-65 identity {}{}{}{}{})",
                mode.name(),
                crate::codec::hex(&id.id),
                match &self.allow {
                    Some(a) => format!(", allow-list of {}", a.len()),
                    None => String::new(),
                },
                match self.pins.len() {
                    0 => String::new(),
                    n => format!(", {n} pinned peer address(es)"),
                },
                match (mode, self.checks_identities()) {
                    (Mode::Require, false) => "; ENCRYPTION ONLY: no allow-list, no pins, peers not authenticated",
                    (Mode::Require, true) => "; peers authenticated",
                    _ => "; migration state: plain connections still accepted, peers not authenticated",
                },
                match (mode, self.plain_allow.len()) {
                    (_, 0) => String::new(),
                    (Mode::Require, n) => format!("; {n} address(es) excepted by --mesh-plain-allow may still connect in plain"),
                    _ => "; --mesh-plain-allow has no effect under offer".to_string(),
                },
            ),
        }
    }

    fn identity(&self) -> io::Result<&Identity> {
        self.identity.as_ref().ok_or_else(|| io::Error::other("mesh: no transport identity loaded"))
    }

    fn live(&self, nonce: [u8; NONCE_LEN]) -> LiveNonce<'_> {
        self.live_nonces.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).insert(nonce);
        LiveNonce { live: &self.live_nonces, nonce }
    }

    /// True when `nonce` belongs to a handshake this node is running now.
    fn is_live(&self, nonce: &[u8]) -> bool {
        <[u8; NONCE_LEN]>::try_from(nonce)
            .is_ok_and(|nonce| self.live_nonces.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).contains(&nonce))
    }

    /// The refusal for a peer (`who`) that proved possession of this node's
    /// own identity. The two cases need opposite reactions from an operator,
    /// so they are told apart and the conflict says what to do (W4-2).
    fn own_identity_error(&self, kind: OwnIdentity, who: &str) -> io::Error {
        let id = self.identity.as_ref().map(|me| crate::codec::hex(&me.id)).unwrap_or_default();
        let text = match kind {
            OwnIdentity::SelfConnection => format!(
                "mesh: {who} is this node itself (its own address is in --peers, or the address is routed \
                 back to it): not a peer, and no connection is made"
            ),
            OwnIdentity::SharedIdentityFile => format!(
                "mesh: IDENTITY CONFLICT: {who} presented this node's own mesh identity {id}. TWO NODES ARE \
                 RUNNING WITH COPIES OF ONE {IDENTITY_FILE} (a data directory that was cloned or restored \
                 onto a second node); this is not a connection of this node to itself. The two will never \
                 connect to each other. To fix it: stop ONE of the two nodes, delete its {IDENTITY_FILE}{} \
                 and start it again. It creates a new identity and prints it as `mesh security: ... \
                 identity <id>`. Nothing else in the data directory depends on that file; only a pin \
                 (`--peers host:port=<id>`) or a --mesh-allow entry on other nodes that names the old \
                 identity has to be changed to the new one.",
                match &self.identity_path {
                    Some(path) => format!(" (this node's copy is {})", path.display()),
                    None => String::new(),
                },
            ),
        };
        io::Error::new(io::ErrorKind::PermissionDenied, OwnIdentityRefusal { kind, text })
    }

    /// Decide whether the identity a peer proved is one this node expects.
    /// `dialed` is the `--peers` address for an outbound connection and
    /// `None` for an inbound one.
    ///
    /// - This node's own identity is never a peer (review CRY-9): a dial
    ///   turned back to its own listener would otherwise complete on both
    ///   ends wherever the fleet shares one allow-list that names every node.
    /// - A pinned dialed address admits exactly its pin, nothing else.
    /// - Otherwise, with an allow-list or any pin configured, the identity
    ///   must be listed or be one of the pinned identities.
    /// - With neither configured there is nothing to check it against, and
    ///   the connection is encrypted but unauthenticated (see
    ///   [`Self::warnings`]).
    fn admit(&self, id: &PeerId, dialed: Option<&str>) -> io::Result<()> {
        let denied = |why: String| Err(io::Error::new(io::ErrorKind::PermissionDenied, why));
        if self.identity.as_ref().is_some_and(|me| me.id == *id) {
            // Both handshakes rule out a connection of this node to itself
            // before they get here, so what is left is a second holder.
            return Err(self.own_identity_error(OwnIdentity::SharedIdentityFile, "a peer"));
        }
        if let Some((addr, pin)) = dialed.and_then(|addr| self.pins.get(addr).map(|pin| (addr, pin))) {
            if pin == id {
                return Ok(());
            }
            return denied(format!(
                "mesh: peer at {addr} presented identity {} but is pinned to {}",
                crate::codec::hex(id),
                crate::codec::hex(pin),
            ));
        }
        if !self.checks_identities() {
            return Ok(());
        }
        let listed = self.allow.as_ref().is_some_and(|allow| allow.contains(id));
        if listed || self.pins.values().any(|pin| pin == id) {
            return Ok(());
        }
        denied(format!(
            "mesh: peer identity {} is not on the allow-list{}",
            crate::codec::hex(id),
            if self.pins.is_empty() { "" } else { " and is not a pinned identity" },
        ))
    }
}

/// Load `mesh_identity.bin`, or create it (0600) on first use. Like
/// `validator.key`, an existing file is loaded only when nobody but its
/// owner can read it (review CRY-9): with an allow-list or pins this key is
/// the node's credential to the whole fleet.
fn load_or_create_identity(path: &Path) -> io::Result<Identity> {
    match crate::keys::read_keystore_file(path) {
        Ok(bytes) => {
            let pk_len = mldsa65::public_key_bytes();
            let sk_len = mldsa65::secret_key_bytes();
            let bad = || io::Error::new(io::ErrorKind::InvalidData, format!("{}: not a mesh identity", path.display()));
            if bytes.len() != IDENTITY_MAGIC.len() + pk_len + sk_len || !bytes.starts_with(IDENTITY_MAGIC) {
                return Err(bad());
            }
            let body = &bytes[IDENTITY_MAGIC.len()..];
            let pk = mldsa65::PublicKey::from_bytes(&body[..pk_len]).map_err(|_| bad())?;
            let sk = mldsa65::SecretKey::from_bytes(&body[pk_len..]).map_err(|_| bad())?;
            // A file whose halves do not belong together would authenticate
            // nobody and fail every handshake with a misleading error.
            let probe = mldsa65::detached_sign_ctx(DOMAIN, CTX_INITIATOR, &sk);
            if mldsa65::verify_detached_signature_ctx(&probe, DOMAIN, CTX_INITIATOR, &pk).is_err() {
                return Err(bad());
            }
            let id = peer_id(pk.as_bytes());
            Ok(Identity { pk, sk, id })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let (pk, sk) = mldsa65::keypair();
            let mut out = Zeroizing::new(Vec::with_capacity(IDENTITY_MAGIC.len() + pk.as_bytes().len() + sk.as_bytes().len()));
            out.extend_from_slice(IDENTITY_MAGIC);
            out.extend_from_slice(pk.as_bytes());
            out.extend_from_slice(sk.as_bytes());
            crate::store::atomic_private_write(path, &out)?;
            let id = peer_id(pk.as_bytes());
            Ok(Identity { pk, sk, id })
        }
        // W4-4: this refusal stops the node at boot. Say that, and the one
        // command that fixes it.
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied && e.raw_os_error().is_none() => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "mesh identity file refused: {e}. The node does not start with --mesh-security offer or \
                 require until this is fixed. The fix is one command, `chmod 600 {}`, then start the node \
                 again: the file itself is fine, the identity stays the same and no peer has to be told.",
                path.display(),
            ),
        )),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "mesh identity file {} cannot be read ({e}). It must belong to the user this node runs as: \
                 `chown` it to that user, `chmod 600 {}`, then start the node again.",
                path.display(),
                path.display(),
            ),
        )),
        Err(e) => Err(e),
    }
}

/// One hex peer id (64 characters) per line; `#` starts a comment.
fn read_allow_list(path: &Path) -> io::Result<HashSet<PeerId>> {
    let text = std::fs::read_to_string(path)?;
    parse_allow_list(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", path.display())))
}

fn parse_allow_list(text: &str) -> Result<HashSet<PeerId>, String> {
    let mut out = HashSet::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let bytes = crate::codec::unhex(line).map_err(|_| format!("line {}: not hex", n + 1))?;
        let id: PeerId = bytes.try_into().map_err(|_| format!("line {}: a peer id is 32 bytes", n + 1))?;
        out.insert(id);
    }
    if out.is_empty() {
        return Err("allow-list is empty; it would refuse every peer".to_string());
    }
    Ok(out)
}

/// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is the same host as `a.b.c.d`: a
/// dual-stack listener reports the former for a peer listed as the latter.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// One IP address per line; `#` starts a comment. Addresses only: a name
/// would have to be resolved, and an inbound connection has no name.
fn parse_plain_allow(text: &str) -> Result<HashSet<IpAddr>, String> {
    let mut out = HashSet::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let ip: IpAddr = line
            .parse()
            .map_err(|_| format!("line {}: `{line}` is not an IP address (no port, no host name, no prefix length)", n + 1))?;
        out.insert(canonical_ip(ip));
    }
    if out.is_empty() {
        return Err("no address listed; remove --mesh-plain-allow instead of passing an empty list".to_string());
    }
    Ok(out)
}

/// A `require` node turned away a peer that did not speak the handshake.
#[derive(Debug)]
struct PlainPeerRefused;

impl fmt::Display for PlainPeerRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("mesh: peer did not start the post-quantum handshake (mesh-security require)")
    }
}

impl std::error::Error for PlainPeerRefused {}

/// True when a handshake error is a `require` listener refusing a peer that
/// did not start the handshake (a legacy or plain peer, or a stripped offer).
pub fn plain_peer_refusal(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<PlainPeerRefused>())
}

/// q, the modulus of ML-KEM (FIPS 203, section 2.4).
const MLKEM_Q: u16 = 3329;
/// The 32-byte seed that ends every ML-KEM encapsulation key (FIPS 203,
/// algorithm 13: `ek = ByteEncode12(t) ‖ rho`).
const MLKEM_SEED_LEN: usize = 32;

/// The modulus check of FIPS 203 section 7.2 (ML-KEM.Encaps, input check 2)
/// on an encapsulation key of any parameter set: every 12-bit coefficient of
/// `ek[..len - 32]` is below q = 3329, which is the same as
/// `ByteEncode12(ByteDecode12(ek[..len - 32])) == ek[..len - 32]`.
///
/// The length (input check 1, "type check") is the caller's: `ek` must
/// already be the exact length of its parameter set. This function only
/// requires what the encoding itself needs: the seed, and three bytes for
/// every two coefficients.
///
/// `pqcrypto-mlkem` 0.1.1 (PQClean) does not make this check; it reduces
/// the coefficients modulo q and encapsulates, so a key has several byte
/// strings and a conforming implementation refuses what this one would
/// accept. The key is public: the function is not constant time and does
/// not need to be.
fn mlkem_encapsulation_key_is_canonical(ek: &[u8]) -> bool {
    let Some(encoded_len) = ek.len().checked_sub(MLKEM_SEED_LEN).filter(|encoded| encoded % 3 == 0) else {
        return false;
    };
    ek[..encoded_len].chunks_exact(3).all(|c| {
        // ByteDecode12: two coefficients in three bytes, little-endian bits.
        let first = u16::from(c[0]) | (u16::from(c[1] & 0x0f) << 8);
        let second = u16::from(c[1] >> 4) | (u16::from(c[2]) << 4);
        first < MLKEM_Q && second < MLKEM_Q
    })
}

/// A responder refused the dialer's ML-KEM encapsulation key: it fails the
/// modulus check of FIPS 203 section 7.2.
#[derive(Debug)]
struct KemKeyRefused;

impl fmt::Display for KemKeyRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "mesh: the peer's ML-KEM encapsulation key is not canonical: a coefficient is not below \
             q = 3329 (FIPS 203 section 7.2, modulus check)",
        )
    }
}

impl std::error::Error for KemKeyRefused {}

/// True when a handshake error is the responder refusing an ML-KEM
/// encapsulation key that fails the modulus check of FIPS 203 section 7.2.
#[cfg_attr(not(test), allow(dead_code))]
pub fn kem_key_refusal(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<KemKeyRefused>())
}

// ── Record layer ────────────────────────────────────────────────────────────

fn nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    Nonce::from(n)
}

/// One direction's sealing state. Never cloned: two sealers on one key would
/// reuse nonces.
pub struct Sealer {
    aead: ChaCha20Poly1305,
    counter: u64,
}

impl Sealer {
    fn new(key: &[u8; 32]) -> Self {
        Sealer { aead: ChaCha20Poly1305::new(Key::from_slice(key)), counter: 0 }
    }

    /// Seal `parts` (concatenated) as one record and write it.
    pub fn write_record<W: Write>(&mut self, w: &mut W, parts: &[&[u8]]) -> io::Result<()> {
        let plain_len = parts.iter().try_fold(0usize, |acc, p| acc.checked_add(p.len()))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "frame length overflow"))?;
        if plain_len == 0 || plain_len > crate::codec::MAX_FIELD_LEN {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad frame length"));
        }
        if self.counter == u64::MAX {
            return Err(io::Error::other("mesh: send counter exhausted"));
        }
        let len = u32::try_from(plain_len + TAG_LEN)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame length exceeds u32"))?
            .to_le_bytes();
        let mut buf = Vec::with_capacity(4 + plain_len + TAG_LEN);
        buf.extend_from_slice(&len);
        for p in parts {
            buf.extend_from_slice(p);
        }
        let tag = self.aead
            .encrypt_in_place_detached(&nonce(self.counter), &len, &mut buf[4..])
            .map_err(|_| io::Error::other("mesh: seal failed"))?;
        self.counter += 1;
        buf.extend_from_slice(&tag);
        w.write_all(&buf)
    }
}

/// One direction's opening state.
pub struct Opener {
    aead: ChaCha20Poly1305,
    counter: u64,
}

impl Opener {
    fn new(key: &[u8; 32]) -> Self {
        Opener { aead: ChaCha20Poly1305::new(Key::from_slice(key)), counter: 0 }
    }

    /// Read and open one record before `deadline`. Any failure is fatal for
    /// the connection: after a bad tag the stream cannot be trusted again.
    pub fn read_record(&mut self, sock: &mut TcpStream, deadline: Instant) -> io::Result<Vec<u8>> {
        self.read_record_of(sock, deadline, None)
    }

    /// The handshake's identity record: the only valid one is exactly
    /// [`auth_len`] bytes of plaintext, so any other length is refused
    /// before a buffer is allocated for it (review CRY-8). Nothing is
    /// authenticated at this point, and the general bound would let any
    /// peer hold `MAX_FIELD_LEN` bytes per half-open handshake.
    fn read_auth_record(&mut self, sock: &mut TcpStream, deadline: Instant) -> io::Result<Vec<u8>> {
        self.read_record_of(sock, deadline, Some(auth_len()))
    }

    fn read_record_of(&mut self, sock: &mut TcpStream, deadline: Instant, exact_plain: Option<usize>) -> io::Result<Vec<u8>> {
        let mut len4 = [0u8; 4];
        crate::net::read_exact_until(sock, &mut len4, deadline)?;
        let len = u32::from_le_bytes(len4) as usize;
        if len <= TAG_LEN || len > crate::codec::MAX_FIELD_LEN + TAG_LEN {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad record length"));
        }
        if exact_plain.is_some_and(|plain| len != plain + TAG_LEN) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "mesh: bad authentication record length"));
        }
        // Audit L1N-04: grown as the bytes arrive, not allocated from the
        // announced length (`net::AnnouncedFrame`). The authentication
        // record above is exact and small; every other record may announce
        // up to the general bound before anything about it is authentic.
        let mut buf = crate::net::read_announced_until(sock, len, deadline)?;
        if self.counter == u64::MAX {
            return Err(io::Error::other("mesh: receive counter exhausted"));
        }
        let body_len = len - TAG_LEN;
        let tag = Tag::clone_from_slice(&buf[body_len..]);
        buf.truncate(body_len);
        self.aead
            .decrypt_in_place_detached(&nonce(self.counter), &len4, &mut buf, &tag)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "mesh: record authentication failed"))?;
        self.counter += 1;
        Ok(buf)
    }
}

/// What a connection runs on after the handshake step. `peer` is the
/// identity the peer proved it holds; the pin and the allow-list, if any,
/// have already been applied to it. With neither configured it is whatever
/// key the peer chose to present, and `authenticated` is false: the session
/// is encrypted, but the peer is no more proven than a plain one (review
/// CRY-7).
#[cfg_attr(not(test), allow(dead_code))]
pub enum Session {
    Plain,
    Sealed { sealer: Sealer, opener: Opener, peer: PeerId, authenticated: bool },
}

impl Session {
    /// True only for a sealed session whose peer identity was checked
    /// against an allow-list or a pin. A handshake under a key generated a
    /// moment ago is not that.
    pub fn authenticated(&self) -> bool {
        matches!(self, Session::Sealed { authenticated: true, .. })
    }
}

// ── Handshake ───────────────────────────────────────────────────────────────

fn handshake_deadline() -> io::Result<Instant> {
    Instant::now()
        .checked_add(HANDSHAKE_TIMEOUT)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "deadline out of range"))
}

fn random_nonce() -> io::Result<[u8; NONCE_LEN]> {
    let mut n = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut n).map_err(|e| io::Error::other(format!("mesh: no randomness: {e}")))?;
    Ok(n)
}

fn transcript(msg1: &[u8], msg2: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(DOMAIN);
    h.update(msg1);
    h.update(msg2);
    h.finalize().into()
}

fn derive_keys(h: &[u8; 32], kem: &[u8], dh: &[u8]) -> io::Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>)> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(kem.len() + dh.len()));
    ikm.extend_from_slice(kem);
    ikm.extend_from_slice(dh);
    let hk = Hkdf::<Sha3_256>::new(Some(h), &ikm);
    let mut i2r = Zeroizing::new([0u8; 32]);
    let mut r2i = Zeroizing::new([0u8; 32]);
    hk.expand(b"bloch-mesh-pq/v1 i2r", &mut *i2r).map_err(|_| io::Error::other("mesh: hkdf"))?;
    hk.expand(b"bloch-mesh-pq/v1 r2i", &mut *r2i).map_err(|_| io::Error::other("mesh: hkdf"))?;
    Ok((i2r, r2i))
}

fn x25519_shared(secret: x25519_dalek::EphemeralSecret, their: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
    let their: [u8; 32] = their.try_into().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "mesh: bad x25519 key"))?;
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(their));
    // A low-order point gives an all-zero secret the peer did not need to
    // know anything to compute. The KEM half would still protect the session,
    // but a peer that sends one is not following the protocol.
    if !shared.was_contributory() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "mesh: non-contributory x25519 key"));
    }
    Ok(Zeroizing::new(*shared.as_bytes()))
}

fn auth_payload(id: &Identity, h: &[u8; 32], ctx: &[u8]) -> Vec<u8> {
    let sig = mldsa65::detached_sign_ctx(h, ctx, &id.sk);
    let mut out = Vec::with_capacity(auth_len());
    out.extend_from_slice(id.pk.as_bytes());
    out.extend_from_slice(sig.as_bytes());
    out
}

fn check_auth(payload: &[u8], h: &[u8; 32], ctx: &[u8]) -> io::Result<PeerId> {
    let bad = || io::Error::new(io::ErrorKind::PermissionDenied, "mesh: peer authentication failed");
    if payload.len() != auth_len() {
        return Err(bad());
    }
    let (pk, sig) = payload.split_at(mldsa65::public_key_bytes());
    let pk = mldsa65::PublicKey::from_bytes(pk).map_err(|_| bad())?;
    let sig = mldsa65::DetachedSignature::from_bytes(sig).map_err(|_| bad())?;
    mldsa65::verify_detached_signature_ctx(&sig, h, ctx, &pk).map_err(|_| bad())?;
    Ok(peer_id(pk.as_bytes()))
}

fn write_all_until(sock: &mut TcpStream, bytes: &[u8], deadline: Instant) -> io::Result<()> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "mesh: handshake deadline exceeded"))?;
    sock.set_write_timeout(Some(remaining))?;
    sock.write_all(bytes)
}

/// Run the initiator side on a freshly connected socket. `Plain` mode returns
/// `Session::Plain` without touching the socket. `dialed` is the `--peers`
/// address the socket was connected to: if it is pinned, the responder must
/// prove exactly that identity, and it is checked before this side sends its
/// own signature.
pub fn handshake_outbound(sock: &mut TcpStream, sec: &MeshSecurity, dialed: &str) -> io::Result<Session> {
    if sec.mode == Mode::Plain {
        return Ok(Session::Plain);
    }
    let me = sec.identity()?;
    let deadline = handshake_deadline()?;

    let x_secret = x25519_dalek::EphemeralSecret::random_from_rng(rand_core::OsRng);
    let x_public = x25519_dalek::PublicKey::from(&x_secret);
    let (ek, dk) = mlkem768::keypair();
    let mut msg1 = Vec::with_capacity(msg1_len());
    msg1.extend_from_slice(&MAGIC);
    msg1.push(VERSION);
    msg1.extend_from_slice(&sec.network);
    msg1.extend_from_slice(x_public.as_bytes());
    msg1.extend_from_slice(ek.as_bytes());
    let nonce = random_nonce()?;
    let _live = sec.live(nonce);
    msg1.extend_from_slice(&nonce);
    write_all_until(sock, &msg1, deadline)?;

    let mut msg2 = vec![0u8; msg2_len()];
    crate::net::read_exact_until(sock, &mut msg2, deadline)?;
    if msg2[..4] != MAGIC || msg2[4] != VERSION {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "mesh: bad handshake reply"));
    }
    let x_r = &msg2[5..5 + X25519_LEN];
    let ct = &msg2[5 + X25519_LEN..5 + X25519_LEN + mlkem768::ciphertext_bytes()];
    let ct = mlkem768::Ciphertext::from_bytes(ct)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "mesh: bad ML-KEM ciphertext"))?;
    let kem = mlkem768::decapsulate(&ct, &dk);
    let dh = x25519_shared(x_secret, x_r)?;
    let h = transcript(&msg1, &msg2);
    let (i2r, r2i) = derive_keys(&h, kem.as_bytes(), &*dh)?;
    let mut sealer = Sealer::new(&i2r);
    let mut opener = Opener::new(&r2i);

    let theirs = opener.read_auth_record(sock, deadline)?;
    let peer = check_auth(&theirs, &h, CTX_RESPONDER)?;
    if peer == me.id {
        // The responder's nonce is one this node generated a moment ago,
        // for a handshake it is still in: the dial came back to its own
        // listener. Any other node, with or without a copy of the identity
        // file, drew its own.
        let kind = if sec.is_live(&msg2[msg2.len() - NONCE_LEN..]) {
            OwnIdentity::SelfConnection
        } else {
            OwnIdentity::SharedIdentityFile
        };
        return Err(sec.own_identity_error(kind, &format!("the node at {dialed}")));
    }
    sec.admit(&peer, Some(dialed))?;
    let mine = auth_payload(me, &h, CTX_INITIATOR);
    let remaining = deadline.checked_duration_since(Instant::now()).unwrap_or_default();
    sock.set_write_timeout(Some(remaining.max(Duration::from_millis(1))))?;
    sealer.write_record(sock, &[&mine])?;
    Ok(Session::Sealed { sealer, opener, peer, authenticated: sec.checks_identities() })
}

/// Wait until four bytes are readable without consuming them, or `deadline`.
/// `Ok(None)` is "nothing arrived in time".
fn sniff(sock: &mut TcpStream, deadline: Instant) -> io::Result<Option<[u8; 4]>> {
    let mut buf = [0u8; 4];
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
            return Ok(None);
        };
        sock.set_read_timeout(Some(remaining))?;
        match sock.peek(&mut buf) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "mesh: closed before speaking")),
            Ok(4) => return Ok(Some(buf)),
            // Fewer than four bytes so far: the rest is in flight.
            Ok(_) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Run the responder side on an accepted socket. `Plain` mode returns
/// `Session::Plain` without touching the socket; `offer` lets a legacy
/// dialer through as `Session::Plain`; `require` refuses it unless its
/// address is a `--mesh-plain-allow` exception.
pub fn handshake_inbound(sock: &mut TcpStream, sec: &MeshSecurity) -> io::Result<Session> {
    if sec.mode == Mode::Plain {
        return Ok(Session::Plain);
    }
    let me = sec.identity()?;
    let deadline = handshake_deadline()?;
    // `offer`, or a `require` node whose operator excepted this address.
    let plain_ok = sec.accepts_plain(sock.peer_addr().ok().map(|address| address.ip()));
    let sniff_deadline = if plain_ok { Instant::now() + SNIFF_TIMEOUT } else { deadline };
    match sniff(sock, sniff_deadline)? {
        Some(first) if first == MAGIC => {}
        _ if plain_ok => return Ok(Session::Plain),
        _ => return Err(io::Error::new(io::ErrorKind::PermissionDenied, PlainPeerRefused)),
    }

    let mut msg1 = vec![0u8; msg1_len()];
    crate::net::read_exact_until(sock, &mut msg1, deadline)?;
    if msg1[4] != VERSION {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "mesh: unsupported handshake version"));
    }
    if msg1[5..37] != sec.network {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "mesh: peer is on another network (genesis mismatch)"));
    }
    // This node's own dial, arriving at its own listener. The dialing side
    // recognises it and hangs up before it authenticates; the handshake goes
    // on as usual here so that it gets that far, and the hang-up is then
    // reported for what it is instead of as a refused peer.
    let from_self = sec.is_live(&msg1[msg1.len() - NONCE_LEN..]);
    let to_itself = || sec.own_identity_error(OwnIdentity::SelfConnection, "the dialer");
    let x_i = &msg1[37..37 + X25519_LEN];
    let ek = &msg1[37 + X25519_LEN..37 + X25519_LEN + mlkem768::public_key_bytes()];
    // FIPS 203 section 7.2: the length is fixed by the layout above; the
    // modulus check is made here because the linked code does not make it.
    // Before any key work, so a refused key costs this node nothing.
    if !mlkem_encapsulation_key_is_canonical(ek) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, KemKeyRefused));
    }
    let ek = mlkem768::PublicKey::from_bytes(ek)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "mesh: bad ML-KEM key"))?;
    let (kem, ct) = mlkem768::encapsulate(&ek);
    let x_secret = x25519_dalek::EphemeralSecret::random_from_rng(rand_core::OsRng);
    let x_public = x25519_dalek::PublicKey::from(&x_secret);
    let dh = x25519_shared(x_secret, x_i)?;

    let mut msg2 = Vec::with_capacity(msg2_len());
    msg2.extend_from_slice(&MAGIC);
    msg2.push(VERSION);
    msg2.extend_from_slice(x_public.as_bytes());
    msg2.extend_from_slice(ct.as_bytes());
    let nonce = random_nonce()?;
    let _live = sec.live(nonce);
    msg2.extend_from_slice(&nonce);
    let h = transcript(&msg1, &msg2);
    let (i2r, r2i) = derive_keys(&h, kem.as_bytes(), &*dh)?;
    let mut sealer = Sealer::new(&r2i);
    let mut opener = Opener::new(&i2r);

    write_all_until(sock, &msg2, deadline)?;
    let mine = auth_payload(me, &h, CTX_RESPONDER);
    sealer.write_record(sock, &[&mine])?;
    let theirs = opener.read_auth_record(sock, deadline).map_err(|e| if from_self { to_itself() } else { e })?;
    let peer = check_auth(&theirs, &h, CTX_INITIATOR)?;
    if peer == me.id {
        return Err(if from_self {
            to_itself()
        } else {
            sec.own_identity_error(OwnIdentity::SharedIdentityFile, "a node that dialed in")
        });
    }
    sec.admit(&peer, None)?;
    Ok(Session::Sealed { sealer, opener, peer, authenticated: sec.checks_identities() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Arc;

    /// B1/P2: `plain` and `offer` on a routable bind are said out loud;
    /// loopback and `require` are not, and `warnings()` is unchanged.
    #[test]
    fn exposure_warning_names_plain_and_offer_on_a_routable_bind() {
        let plain = MeshSecurity::plain();
        for loopback in ["127.0.0.1", "127.8.8.8", "::1"] {
            assert_eq!(plain.exposure_warning(loopback), None, "{loopback}");
        }
        for routable in ["0.0.0.0", "::", "10.8.0.4", "203.0.113.7", "not-an-ip"] {
            let warning = plain.exposure_warning(routable).expect(routable);
            assert!(warning.contains("PLAIN") && warning.contains(routable), "{warning}");
        }
        assert!(plain.warnings().is_empty());

        let dir = std::env::temp_dir().join(format!("mesh-exposure-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let offer = MeshSecurity::load(Mode::Offer, [7u8; 32], &dir, None, &[], &[], false).unwrap();
        assert_eq!(offer.exposure_warning("127.0.0.1"), None);
        let warning = offer.exposure_warning("0.0.0.0").expect("offer on a routable bind");
        assert!(warning.contains("offer") && warning.contains("force plain"), "{warning}");
        let require = MeshSecurity::load(Mode::Require, [7u8; 32], &dir, None, &[], &[], false).unwrap();
        assert_eq!(require.exposure_warning("0.0.0.0"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    const NET: [u8; 32] = [7; 32];

    fn pair(
        client: Arc<MeshSecurity>,
        server: Arc<MeshSecurity>,
    ) -> (io::Result<(Session, TcpStream)>, io::Result<(Session, TcpStream)>) {
        pair_with(|_| client, server)
    }

    /// Like [`pair`], but the client is built once the listener's address is
    /// known, so it can pin that address.
    fn pair_with(
        client: impl FnOnce(&str) -> Arc<MeshSecurity>,
        server: Arc<MeshSecurity>,
    ) -> (io::Result<(Session, TcpStream)>, io::Result<(Session, TcpStream)>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dialed = addr.to_string();
        let client = client(&dialed);
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            handshake_inbound(&mut s, &server).map(|x| (x, s))
        });
        let mut c = TcpStream::connect(addr).unwrap();
        // A failed client drops its socket here, which is what unblocks a
        // server still waiting on it.
        let cli = handshake_outbound(&mut c, &client, &dialed).map(|x| (x, c));
        (cli, srv.join().unwrap())
    }

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    #[test]
    fn sealed_sessions_authenticate_both_sides_and_carry_frames() {
        let a = Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None));
        let b = Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None));
        let (cli, srv) = pair(a.clone(), b.clone());
        let (Session::Sealed { sealer: mut cs, opener: mut co, peer: cp, .. }, mut csock) = cli.unwrap() else { panic!("client not sealed") };
        let (Session::Sealed { sealer: mut ss, opener: mut so, peer: sp, .. }, mut ssock) = srv.unwrap() else { panic!("server not sealed") };
        assert_eq!(cp, b.identity_id().unwrap());
        assert_eq!(sp, a.identity_id().unwrap());
        cs.write_record(&mut csock, &[&[0x02], b"attestation"]).unwrap();
        assert_eq!(so.read_record(&mut ssock, far()).unwrap(), b"\x02attestation");
        ss.write_record(&mut ssock, &[b"\x01block"]).unwrap();
        ss.write_record(&mut ssock, &[b"\x01block2"]).unwrap();
        assert_eq!(co.read_record(&mut csock, far()).unwrap(), b"\x01block");
        assert_eq!(co.read_record(&mut csock, far()).unwrap(), b"\x01block2");
    }

    /// Audit L1N-04: a sealed record larger than one read step is opened
    /// unchanged by the reader that grows its buffer as the bytes arrive.
    #[test]
    fn a_sealed_record_spanning_read_steps_is_opened_unchanged() {
        let a = Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None));
        let b = Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None));
        let (cli, srv) = pair(a, b);
        let (Session::Sealed { sealer: mut cs, .. }, mut csock) = cli.unwrap() else { panic!("client not sealed") };
        let (Session::Sealed { opener: mut so, .. }, mut ssock) = srv.unwrap() else { panic!("server not sealed") };
        let step = crate::net::FRAME_READ_STEP;
        let frames: Vec<Vec<u8>> = [step - TAG_LEN, step - TAG_LEN + 1, 3 * step + 17]
            .iter()
            .map(|len| (0..*len).map(|i| (i.wrapping_mul(31) ^ (i >> 8)) as u8).collect())
            .collect();
        let sent = frames.clone();
        let writer = std::thread::spawn(move || {
            for frame in &sent {
                cs.write_record(&mut csock, &[frame]).unwrap();
            }
            csock
        });
        for (n, frame) in frames.iter().enumerate() {
            let read = so.read_record(&mut ssock, Instant::now() + Duration::from_secs(20)).unwrap();
            assert!(read == *frame, "record {n} ({} bytes) differs", frame.len());
        }
        drop(writer.join().unwrap());
    }

    #[test]
    fn records_are_not_plaintext_and_tampering_is_fatal() {
        let a = Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None));
        let b = Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None));
        let (cli, srv) = pair(a, b);
        let (Session::Sealed { sealer: mut cs, .. }, _c) = cli.unwrap() else { panic!() };
        let (Session::Sealed { opener: mut so, .. }, _s) = srv.unwrap() else { panic!() };
        let mut wire = Vec::new();
        cs.write_record(&mut wire, &[b"\x02secret-attestation"]).unwrap();
        assert!(!wire.windows(6).any(|w| w == b"secret"), "payload visible on the wire");
        let last = wire.len() - 1;
        wire[last] ^= 1;
        // Feed the tampered record through a loopback socket.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut w = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut r, _) = l.accept().unwrap();
        w.write_all(&wire).unwrap();
        assert!(so.read_record(&mut r, far()).is_err());
    }

    #[test]
    fn allow_list_refuses_unknown_identities_on_both_sides() {
        let stranger = Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None));
        let known = MeshSecurity::ephemeral(Mode::Require, NET, None);
        let gate = Arc::new(MeshSecurity::ephemeral(
            Mode::Require,
            NET,
            Some(HashSet::from([known.identity_id().unwrap()])),
        ));
        let (_cli, srv) = pair(stranger.clone(), gate.clone());
        assert_eq!(srv.err().unwrap().kind(), io::ErrorKind::PermissionDenied);
        let (cli, _srv) = pair(gate.clone(), stranger);
        assert_eq!(cli.err().unwrap().kind(), io::ErrorKind::PermissionDenied);
        let (cli, srv) = pair(Arc::new(known), gate);
        assert!(cli.is_ok() && srv.is_ok());
    }

    #[test]
    fn another_network_is_refused() {
        let a = Arc::new(MeshSecurity::ephemeral(Mode::Require, [1; 32], None));
        let b = Arc::new(MeshSecurity::ephemeral(Mode::Require, [2; 32], None));
        let (cli, srv) = pair(a, b);
        assert!(cli.is_err());
        assert_eq!(srv.err().unwrap().kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn offer_lets_a_legacy_dialer_through_and_require_does_not() {
        for (mode, plain_ok) in [(Mode::Offer, true), (Mode::Require, false)] {
            let sec = Arc::new(MeshSecurity::ephemeral(mode, NET, None));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = std::thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                handshake_inbound(&mut s, &sec).map(|x| matches!(x, Session::Plain))
            });
            let mut c = TcpStream::connect(addr).unwrap();
            // A legacy frame: length 9, get-blocks after slot 0.
            c.write_all(&9u32.to_le_bytes()).unwrap();
            c.write_all(&[0x03, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
            let got = srv.join().unwrap();
            assert_eq!(got.as_ref().ok().copied(), if plain_ok { Some(true) } else { None }, "{mode:?}");
        }
    }

    #[test]
    fn legacy_listener_refuses_the_handshake_magic_as_a_length() {
        assert!(u32::from_le_bytes(MAGIC) as usize > crate::codec::MAX_FIELD_LEN);
    }

    #[test]
    fn plain_mode_touches_nothing() {
        let sec = MeshSecurity::plain();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut s, _) = listener.accept().unwrap();
        assert!(matches!(handshake_outbound(&mut c, &sec, "127.0.0.1:1").unwrap(), Session::Plain));
        assert!(matches!(handshake_inbound(&mut s, &sec).unwrap(), Session::Plain));
    }

    #[test]
    fn identity_file_round_trips_and_rejects_garbage() {
        let dir = std::env::temp_dir().join(format!("mesh-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let first = MeshSecurity::load(Mode::Offer, NET, &dir, None, &[], &[], false).unwrap();
        let again = MeshSecurity::load(Mode::Offer, NET, &dir, None, &[], &[], false).unwrap();
        assert_eq!(first.identity_id(), again.identity_id());
        std::fs::write(dir.join(IDENTITY_FILE), b"nope").unwrap();
        assert!(MeshSecurity::load(Mode::Offer, NET, &dir, None, &[], &[], false).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review CRY-7: only a session whose peer identity was checked counts
    /// as authenticated. Encryption-only `require` (no allow-list, no pins)
    /// seals the session and proves nothing about the peer.
    #[test]
    fn only_a_checked_identity_makes_a_session_authenticated() {
        let a = Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None));
        let b = Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None));
        let (cli, srv) = pair(a.clone(), b);
        assert!(!cli.unwrap().0.authenticated(), "no allow-list, no pin: encryption only");
        assert!(!srv.unwrap().0.authenticated());
        assert!(!Session::Plain.authenticated());

        let gate = Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, Some(HashSet::from([a.identity_id().unwrap()]))));
        let (cli, srv) = pair(a, gate);
        assert!(srv.unwrap().0.authenticated(), "the listed identity was checked");
        assert!(!cli.unwrap().0.authenticated(), "the dialer checked nothing");
    }

    /// Review CRY-8: the identity record has one valid length. A peer that
    /// announces a larger one is refused at once, before any buffer of that
    /// size exists and without waiting for the bytes (the read would
    /// otherwise run to the handshake deadline).
    #[test]
    fn an_oversized_authentication_record_is_refused_before_it_is_read() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut w = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut r, _) = l.accept().unwrap();
        // Within the general record bound, far above the identity record.
        w.write_all(&(1u32 << 20).to_le_bytes()).unwrap();
        let started = Instant::now();
        let err = Opener::new(&[9; 32]).read_auth_record(&mut r, far()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        assert!(err.to_string().contains("authentication record length"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2), "refused on the length alone");
        // One byte short or long is refused the same way; the general
        // reader still takes such a length (and then waits for the body).
        for len in [auth_len() + TAG_LEN - 1, auth_len() + TAG_LEN + 1] {
            w.write_all(&(len as u32).to_le_bytes()).unwrap();
            let err = Opener::new(&[9; 32]).read_auth_record(&mut r, far()).unwrap_err();
            assert!(err.to_string().contains("authentication record length"), "{err}");
        }
        drop(w);
    }

    /// Review CRY-9: a node never admits its own identity. A dial that is
    /// turned back to the node's own listener fails on the dialer with the
    /// self-identity refusal (and the listener's handshake fails with it),
    /// with or without an allow-list that names the node.
    #[test]
    fn a_node_does_not_accept_its_own_identity_as_a_peer() {
        let me = MeshSecurity::ephemeral(Mode::Require, NET, None);
        let id = me.identity_id().unwrap();
        let me = Arc::new(MeshSecurity { allow: Some(HashSet::from([id])), ..me });
        let (cli, srv) = pair(me.clone(), me.clone());
        let err = cli.err().expect("a self-connection must be refused");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(own_identity_refusal(&err), Some(OwnIdentity::SelfConnection), "{err}");
        assert_eq!(own_identity_refusal(&srv.err().expect("refused")), Some(OwnIdentity::SelfConnection));
        assert!(me.admit(&id, None).is_err(), "inbound as well");

        let open = Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None));
        let (cli, srv) = pair(open.clone(), open.clone());
        assert!(cli.is_err() && srv.is_err(), "encryption-only mode refuses itself too");
        assert!(open.live_nonces.lock().unwrap().is_empty(), "a finished handshake leaves no nonce behind");
    }

    /// W4-2: a peer that presents this node's own identity is either this
    /// node (its own address in `--peers`, a NAT hairpin) or another node
    /// started from a copy of its data directory. The first is harmless and
    /// is reported as such on both ends; the second is the one an operator
    /// must act on, and it says so: what happened, and how to regenerate.
    #[test]
    fn a_copied_identity_file_is_told_apart_from_a_connection_to_itself() {
        let dir = std::env::temp_dir().join(format!("mesh-id-twin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let node = || Arc::new(MeshSecurity::load(Mode::Require, NET, &dir, None, &[], &[], false).unwrap());
        // Two nodes, one identity file.
        let (first, second) = (node(), node());
        assert_eq!(first.identity_id(), second.identity_id());
        let (cli, srv) = pair(first.clone(), second);
        let err = cli.err().expect("a node holding the same identity must be refused");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(own_identity_refusal(&err), Some(OwnIdentity::SharedIdentityFile), "{err}");
        let text = err.to_string();
        for needle in [
            "IDENTITY CONFLICT",
            "TWO NODES ARE RUNNING WITH COPIES OF ONE mesh_identity.bin",
            "not a connection of this node to itself",
            "stop ONE of the two nodes, delete its mesh_identity.bin",
            &dir.join(IDENTITY_FILE).display().to_string(),
            &crate::codec::hex(&first.identity_id().unwrap()),
        ] {
            assert!(text.contains(needle), "`{needle}` missing from: {text}");
        }
        // The dialer hangs up before it authenticates, so the listener sees
        // a peer that went away, not one it could name.
        assert_eq!(own_identity_refusal(&srv.err().expect("refused")), None);

        // An old dialer (before CRY-9) does not check and authenticates:
        // then it is the listener that names the conflict.
        assert_eq!(own_identity_refusal(&first.admit(&first.identity_id().unwrap(), None).unwrap_err()),
            Some(OwnIdentity::SharedIdentityFile));

        // The same node at both ends is not that, with the same file.
        let (cli, srv) = pair(first.clone(), first);
        let err = cli.err().expect("refused");
        assert_eq!(own_identity_refusal(&err), Some(OwnIdentity::SelfConnection), "{err}");
        assert!(!err.to_string().contains("CONFLICT"), "{err}");
        assert_eq!(own_identity_refusal(&srv.err().expect("refused")), Some(OwnIdentity::SelfConnection));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review CRY-9: the transport identity is loaded only at owner-only
    /// permissions, like `validator.key`.
    #[cfg(unix)]
    #[test]
    fn a_group_or_world_readable_identity_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("mesh-id-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let first = MeshSecurity::load(Mode::Offer, NET, &dir, None, &[], &[], false).unwrap();
        let path = dir.join(IDENTITY_FILE);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        for mode in [0o644, 0o640, 0o604] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = MeshSecurity::load(Mode::Offer, NET, &dir, None, &[], &[], false).err().expect("refused");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{mode:o}: {err}");
            // W4-4: the refusal stops the node at boot, so it names the
            // exact command that lets it start.
            let text = err.to_string();
            assert!(text.contains(&format!("`chmod 600 {}`", path.display())), "{text}");
            assert!(text.contains(&format!("mode {mode:04o}")) && text.contains("does not start"), "{text}");
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let again = MeshSecurity::load(Mode::Offer, NET, &dir, None, &[], &[], false).unwrap();
        assert_eq!(first.identity_id(), again.identity_id());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn allow_list_parsing() {
        let id = [0xab; 32];
        let text = format!("# fleet\n{}  # n01\n\n", crate::codec::hex(&id));
        assert_eq!(parse_allow_list(&text).unwrap(), HashSet::from([id]));
        assert!(parse_allow_list("# nothing\n").is_err());
        assert!(parse_allow_list("abcd\n").is_err());
    }

    #[test]
    fn pinned_dial_refuses_a_different_identity_and_accepts_the_pinned_one() {
        let server = Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None));
        let server_id = server.identity_id().unwrap();
        let other_id = MeshSecurity::ephemeral(Mode::Require, NET, None).identity_id().unwrap();

        // The peer at the pinned address holds a different key: refused by
        // the dialer, which names both identities.
        let (cli, _srv) = pair_with(
            |addr| Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None).with_pin(addr, other_id)),
            server.clone(),
        );
        let err = cli.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let text = err.to_string();
        assert!(text.contains(&crate::codec::hex(&server_id)) && text.contains(&crate::codec::hex(&other_id)), "{text}");

        // The matching pin is accepted and the session is with that identity.
        let (cli, srv) = pair_with(
            |addr| Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None).with_pin(addr, server_id)),
            server,
        );
        let (Session::Sealed { peer, .. }, _c) = cli.unwrap() else { panic!("client not sealed") };
        assert_eq!(peer, server_id);
        assert!(srv.is_ok());
    }

    #[test]
    fn a_pin_overrides_the_allow_list_for_its_address() {
        // Both identities are on the allow-list, but the dialed address is
        // pinned to one of them: the other listed key is refused there.
        let server = Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None));
        let server_id = server.identity_id().unwrap();
        let other_id = [0x5a; 32];
        let allow = HashSet::from([server_id, other_id]);
        let (cli, _srv) = pair_with(
            |addr| Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, Some(allow.clone())).with_pin(addr, other_id)),
            server.clone(),
        );
        assert_eq!(cli.err().unwrap().kind(), io::ErrorKind::PermissionDenied);
        // A pin is sufficient on its own address: the pinned identity need
        // not be on the allow-list as well.
        let (cli, _srv) = pair_with(
            |addr| Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, Some(HashSet::from([other_id]))).with_pin(addr, server_id)),
            server,
        );
        assert!(cli.is_ok());
    }

    #[test]
    fn pins_admit_only_pinned_identities_inbound() {
        // A node whose only configuration is a pin no longer accepts an
        // arbitrary identity on its listener; the pinned peer dialling back
        // is admitted.
        let pinned = Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None));
        let gate = Arc::new(
            MeshSecurity::ephemeral(Mode::Require, NET, None).with_pin("192.0.2.1:9000", pinned.identity_id().unwrap()),
        );
        let stranger = Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None));
        let (_cli, srv) = pair(stranger, gate.clone());
        assert_eq!(srv.err().unwrap().kind(), io::ErrorKind::PermissionDenied);
        let (cli, srv) = pair(pinned, gate);
        assert!(cli.is_ok() && srv.is_ok());
    }

    #[test]
    fn require_without_identities_warns_and_strict_refuses() {
        let dir = std::env::temp_dir().join(format!("mesh-strict-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let id = [0xab; 32];
        let allow_path = dir.join("allow.txt");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&allow_path, format!("{}\n", crate::codec::hex(&id))).unwrap();
        let peer = "192.0.2.1:9000".to_string();
        let peers = [peer.clone()];
        let pins = [(peer.clone(), id)];

        // Default: starts, and says in the warning and in the summary that
        // nobody is authenticated.
        let open = MeshSecurity::load(Mode::Require, NET, &dir, None, &peers, &[], false).unwrap();
        let warnings = open.warnings();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("NOT AUTHENTICATED") && warnings[0].contains("--mesh-require-authenticated"));
        assert!(open.summary().contains("ENCRYPTION ONLY"));

        // Strict: the same configuration refuses to start.
        let err = MeshSecurity::load(Mode::Require, NET, &dir, None, &peers, &[], true).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        // Strict makes no sense where plain connections are still accepted.
        assert!(MeshSecurity::load(Mode::Offer, NET, &dir, Some(&allow_path), &peers, &[], true).is_err());
        assert!(MeshSecurity::load(Mode::Plain, NET, &dir, None, &peers, &[], true).is_err());

        // An allow-list or pins satisfy strict and silence the warning.
        for (allow, pins) in [(Some(allow_path.as_path()), &[][..]), (None, &pins[..]), (Some(allow_path.as_path()), &pins[..])] {
            for strict in [false, true] {
                let sec = MeshSecurity::load(Mode::Require, NET, &dir, allow, &peers, pins, strict).unwrap();
                assert!(sec.warnings().is_empty());
                assert!(sec.summary().contains("peers authenticated"), "{}", sec.summary());
            }
        }
        // `offer` and `plain` keep booting without a warning, as before.
        assert!(MeshSecurity::load(Mode::Offer, NET, &dir, None, &peers, &[], false).unwrap().warnings().is_empty());
        assert!(MeshSecurity::plain().warnings().is_empty());

        // Pins without an allow-list must cover every dialed peer; with an
        // allow-list the unpinned peer is checked against the list instead.
        let two = [peer.clone(), "192.0.2.2:9000".to_string()];
        assert!(MeshSecurity::load(Mode::Require, NET, &dir, None, &two, &pins, false).is_err());
        assert!(MeshSecurity::load(Mode::Require, NET, &dir, Some(&allow_path), &two, &pins, false).is_ok());
        // Pins mean nothing on the plain transport.
        assert!(MeshSecurity::load(Mode::Plain, NET, &dir, None, &peers, &pins, false).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_pin_parsing() {
        let id = [0xcd; 32];
        let hex = crate::codec::hex(&id);
        let entries = ["10.0.0.1:9000".to_string(), format!("10.0.0.2:9000={hex}"), format!("[::1]:9000={hex}")];
        let (addrs, pins) = split_peer_pins(&entries).unwrap();
        assert_eq!(addrs, ["10.0.0.1:9000", "10.0.0.2:9000", "[::1]:9000"]);
        assert_eq!(pins, [("10.0.0.2:9000".to_string(), id), ("[::1]:9000".to_string(), id)]);
        // Unpinned lists pass through untouched.
        let plain = ["a:1".to_string(), "b:2".to_string()];
        assert_eq!(split_peer_pins(&plain).unwrap(), (plain.to_vec(), Vec::new()));
        for bad in ["10.0.0.1:9000=", "10.0.0.1:9000=abcd", "10.0.0.1:9000=zz", &format!("={hex}")] {
            assert!(split_peer_pins(&[bad.to_string()]).is_err(), "{bad}");
        }
        let other = crate::codec::hex(&[0xce; 32]);
        assert!(split_peer_pins(&[format!("a:1={hex}"), format!("a:1={other}")]).is_err());
        assert!(split_peer_pins(&[format!("a:1={hex}"), format!("a:1={hex}")]).is_ok());
    }

    // ── `require`: downgrade resistance and the staged-migration exception ──

    /// Which byte of which direction an on-path party changes.
    #[derive(Clone, Copy)]
    enum Flip {
        Nothing,
        ToListener(usize),
        ToDialer(usize),
    }

    /// [`pair`], with a party on the path that relays every byte and flips
    /// one bit of the chosen byte.
    fn pair_through_relay(
        client: Arc<MeshSecurity>,
        server: Arc<MeshSecurity>,
        flip: Flip,
    ) -> (io::Result<(Session, TcpStream)>, io::Result<(Session, TcpStream)>) {
        use std::io::Read;
        use std::net::Shutdown;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = listener.local_addr().unwrap();
        let relay = TcpListener::bind("127.0.0.1:0").unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            handshake_inbound(&mut s, &server).map(|x| (x, s))
        });
        fn pump(mut from: TcpStream, mut to: TcpStream, flip: Option<usize>) -> std::thread::JoinHandle<()> {
            std::thread::spawn(move || {
                let mut seen = 0usize;
                let mut buf = [0u8; 4096];
                loop {
                    let n = match from.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if let Some(at) = flip.filter(|at| (seen..seen + n).contains(at)) {
                        buf[at - seen] ^= 1;
                    }
                    seen += n;
                    if to.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                let _ = to.shutdown(Shutdown::Both);
                let _ = from.shutdown(Shutdown::Both);
            })
        }
        let on_path = std::thread::spawn(move || {
            let (down, _) = relay.accept().unwrap();
            let up = TcpStream::connect(target).unwrap();
            let (to_listener, to_dialer) = match flip {
                Flip::Nothing => (None, None),
                Flip::ToListener(at) => (Some(at), None),
                Flip::ToDialer(at) => (None, Some(at)),
            };
            let a = pump(down.try_clone().unwrap(), up.try_clone().unwrap(), to_listener);
            let b = pump(up, down, to_dialer);
            a.join().unwrap();
            b.join().unwrap();
        });
        let dialed = relay_addr.to_string();
        let mut c = TcpStream::connect(relay_addr).unwrap();
        let cli = handshake_outbound(&mut c, &client, &dialed).map(|x| (x, c));
        let srv = srv.join().unwrap();
        // Both ends are done; closing them is what stops the relay.
        let out = (cli, srv);
        if out.0.is_err() || out.1.is_err() {
            on_path.join().unwrap();
        }
        out
    }

    #[test]
    fn a_modified_handshake_is_detected_and_never_becomes_a_session() {
        let node = || Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None));
        // Control: the relay itself changes nothing about the outcome.
        let (cli, srv) = pair_through_relay(node(), node(), Flip::Nothing);
        assert!(matches!(cli, Ok((Session::Sealed { .. }, _))) && matches!(srv, Ok((Session::Sealed { .. }, _))));

        let x25519_i = 37;
        let mlkem_ek = 37 + X25519_LEN + 100;
        let nonce_i = msg1_len() - 1;
        let x25519_r = 5;
        let mlkem_ct = 5 + X25519_LEN + 100;
        let nonce_r = msg2_len() - 1;
        let responder_auth = msg2_len() + 4 + 10;
        let initiator_auth = msg1_len() + 4 + 10;
        for (what, flip) in [
            ("magic", Flip::ToListener(0)),
            ("version", Flip::ToListener(4)),
            ("network", Flip::ToListener(5)),
            ("initiator x25519 key", Flip::ToListener(x25519_i)),
            ("ML-KEM encapsulation key", Flip::ToListener(mlkem_ek)),
            ("initiator nonce", Flip::ToListener(nonce_i)),
            ("initiator identity record", Flip::ToListener(initiator_auth)),
            ("reply magic", Flip::ToDialer(0)),
            ("reply version", Flip::ToDialer(4)),
            ("responder x25519 key", Flip::ToDialer(x25519_r)),
            ("ML-KEM ciphertext", Flip::ToDialer(mlkem_ct)),
            ("responder nonce", Flip::ToDialer(nonce_r)),
            ("responder identity record", Flip::ToDialer(responder_auth)),
        ] {
            let (cli, srv) = pair_through_relay(node(), node(), flip);
            // The listener is the side that would act on the session, so it
            // must refuse every one of these. The dialer finishes before the
            // listener has read its identity record, so that one change is
            // the listener's alone to catch.
            assert!(srv.is_err(), "listener accepted a handshake with a modified {what}");
            if !matches!(flip, Flip::ToListener(at) if at == initiator_auth) {
                assert!(cli.is_err(), "dialer accepted a handshake with a modified {what}");
            }
        }
    }

    /// An on-path party that strips the offer: it swallows the dialer's
    /// `msg1`, shows the listener a legacy frame instead, and closes on the
    /// dialer the way a legacy node closes on `"BPQ1"`.
    fn strip_the_offer(
        client: Arc<MeshSecurity>,
        server: Arc<MeshSecurity>,
    ) -> (io::Result<Session>, io::Result<Session>) {
        use std::io::Read;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = listener.local_addr().unwrap();
        let relay = TcpListener::bind("127.0.0.1:0").unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            handshake_inbound(&mut s, &server)
        });
        let on_path = std::thread::spawn(move || {
            let (mut down, _) = relay.accept().unwrap();
            let mut up = TcpStream::connect(target).unwrap();
            let mut offer = vec![0u8; msg1_len()];
            down.read_exact(&mut offer).unwrap();
            assert_eq!(offer[..4], MAGIC);
            drop(down);
            // A legacy frame: length 9, get-blocks after slot 0.
            up.write_all(&9u32.to_le_bytes()).unwrap();
            up.write_all(&[0x03, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
            up
        });
        let mut c = TcpStream::connect(relay_addr).unwrap();
        let cli = handshake_outbound(&mut c, &client, &relay_addr.to_string());
        let srv = srv.join().unwrap();
        drop(on_path.join().unwrap());
        (cli, srv)
    }

    #[test]
    fn a_stripped_offer_is_refused_by_require_on_both_ends() {
        let node = |mode| Arc::new(MeshSecurity::ephemeral(mode, NET, None));
        let (cli, srv) = strip_the_offer(node(Mode::Require), node(Mode::Require));
        // The dialer gets no session of any kind out of the handshake (and
        // `net.rs` gives a `require` dialer no plain fallback).
        assert!(cli.is_err());
        // The listener names the refusal for what it is.
        let refusal = srv.err().expect("a require listener accepted a stripped offer");
        assert!(plain_peer_refusal(&refusal), "{refusal}");
        assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);

        // `offer` is unchanged: the same attack still yields a plain session
        // on the listener. That is the documented weakness of the migration
        // state, and the reason the fleet moves to `require`.
        let (cli, srv) = strip_the_offer(node(Mode::Offer), node(Mode::Offer));
        assert!(cli.is_err());
        assert!(matches!(srv, Ok(Session::Plain)));
    }

    fn legacy_dial(sec: Arc<MeshSecurity>) -> io::Result<Session> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            handshake_inbound(&mut s, &sec)
        });
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(&9u32.to_le_bytes()).unwrap();
        // A listener that refuses this peer may close the connection after
        // the first bytes; the rest of the frame then fails to go out. That
        // is the refusal the caller reads below, not a failure of this dial.
        let _ = c.write_all(&[0x03, 0, 0, 0, 0, 0, 0, 0, 0]);
        srv.join().unwrap()
    }

    #[test]
    fn plain_exception_admits_a_legacy_peer_only_from_a_listed_address() {
        let require = || MeshSecurity::ephemeral(Mode::Require, NET, None);
        let here: IpAddr = "127.0.0.1".parse().unwrap();
        let elsewhere: IpAddr = "192.0.2.7".parse().unwrap();

        // Listed address: plain is accepted, as under `offer`.
        assert!(matches!(legacy_dial(Arc::new(require().with_plain_allow_ip(here))), Ok(Session::Plain)));
        // The exception is for that address alone.
        let refusal = legacy_dial(Arc::new(require().with_plain_allow_ip(elsewhere))).err().unwrap();
        assert!(plain_peer_refusal(&refusal));
        // No exception: `require` as before.
        assert!(plain_peer_refusal(&legacy_dial(Arc::new(require())).err().unwrap()));

        // An excepted address that does speak the handshake is sealed.
        let (cli, srv) = pair(Arc::new(require()), Arc::new(require().with_plain_allow_ip(here)));
        assert!(matches!(cli, Ok((Session::Sealed { .. }, _))) && matches!(srv, Ok((Session::Sealed { .. }, _))));

        // What the dialer in `net.rs` asks before a plain fallback.
        let excepted = require().with_plain_allow_ip(here);
        assert!(excepted.accepts_plain(Some(here)));
        assert!(excepted.accepts_plain(Some("::ffff:127.0.0.1".parse().unwrap())));
        assert!(!excepted.accepts_plain(Some(elsewhere)));
        assert!(!excepted.accepts_plain(None));
        assert!(!require().accepts_plain(Some(here)));
        assert!(MeshSecurity::ephemeral(Mode::Offer, NET, None).accepts_plain(None));
        assert!(!MeshSecurity::ephemeral(Mode::Offer, NET, None).is_plain_exception(Some(here)));
        assert!(excepted.warnings().iter().any(|w| w.contains("--mesh-plain-allow") && w.contains("127.0.0.1")));
        assert!(excepted.summary().contains("--mesh-plain-allow"));
        assert!(!require().summary().contains("--mesh-plain-allow"));
    }

    #[test]
    fn plain_allow_file_is_parsed_strictly_and_only_valid_under_require() {
        let parsed = parse_plain_allow("# externals\n203.0.113.9  # validator A\n\n2001:db8::1\n::ffff:198.51.100.4\n").unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(parsed, HashSet::from([ip("203.0.113.9"), ip("2001:db8::1"), ip("198.51.100.4")]));
        for bad in ["", "# nothing\n", "203.0.113.9:9000\n", "node.example\n", "203.0.113.0/24\n"] {
            assert!(parse_plain_allow(bad).is_err(), "{bad:?}");
        }

        let dir = std::env::temp_dir().join(format!("bloch-mesh-plain-allow-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("plain-allow.txt");
        std::fs::write(&file, "203.0.113.9\n").unwrap();
        let require = || MeshSecurity::ephemeral(Mode::Require, NET, None);
        let loaded = require().with_plain_allow_file(&file, false).unwrap();
        assert!(loaded.accepts_plain(Some(ip("203.0.113.9"))));
        // Under `offer` the list is accepted and changes nothing (rollback
        // keeps the flag); never under `plain` or with
        // --mesh-require-authenticated.
        let offer = MeshSecurity::ephemeral(Mode::Offer, NET, None).with_plain_allow_file(&file, false).unwrap();
        assert!(offer.accepts_plain(Some(ip("192.0.2.1"))) && !offer.is_plain_exception(Some(ip("203.0.113.9"))));
        assert!(offer.warnings().is_empty());
        assert!(offer.summary().contains("no effect under offer"));
        assert!(MeshSecurity::plain().with_plain_allow_file(&file, false).is_err());
        assert!(require().with_plain_allow_file(&file, true).is_err());
        assert!(require().with_plain_allow_file(&dir.join("missing.txt"), false).is_err());
        std::fs::write(&file, "not-an-address\n").unwrap();
        assert!(require().with_plain_allow_file(&file, false).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    // ── Interoperability with the released node (`0067547f`) ────────────────
    //
    // The fleet is upgraded in waves and external validators upgrade later,
    // so a node of this build started with today's argv (`--mesh-security
    // offer`) spends weeks next to released nodes. `released` is their
    // handshake, verbatim.

    use super::released_0067547f as released;

    /// The released end of these tests is the released file, not a copy
    /// that drifted: SHA3-256 of
    /// `git show 0067547f:crates/bloch-pos-node/src/mesh_pq.rs | sed -n '1,1026p'`.
    #[test]
    fn the_released_handshake_under_test_is_the_released_source() {
        let digest = Sha3_256::digest(include_bytes!("mesh_pq/released_0067547f.rs"));
        assert_eq!(crate::codec::hex(&digest), "aafcb2ebddc326f9fd25b9092678e5fae5f74cac79384c4064b78e75197dbecd");
    }

    /// One connection: `dial` runs on the connecting socket, `listen` on the
    /// accepted one.
    fn across<C, S>(
        dial: impl FnOnce(&mut TcpStream, &str) -> io::Result<C>,
        listen: impl FnOnce(&mut TcpStream) -> io::Result<S> + Send + 'static,
    ) -> (io::Result<(C, TcpStream)>, io::Result<(S, TcpStream)>)
    where
        S: Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            listen(&mut s).map(|x| (x, s))
        });
        let mut c = TcpStream::connect(addr).unwrap();
        let cli = dial(&mut c, &addr.to_string()).map(|x| (x, c));
        (cli, srv.join().unwrap())
    }

    fn released_mode(mode: Mode) -> released::Mode {
        match mode {
            Mode::Plain => released::Mode::Plain,
            Mode::Offer => released::Mode::Offer,
            Mode::Require => released::Mode::Require,
        }
    }

    #[test]
    fn offer_seals_with_a_released_node_in_both_directions_and_frames_cross() {
        let frame_out = [0x02u8, 1, 2, 3, 4, 5];
        let frame_back = vec![0x01u8; 70_000];
        // A released peer runs `offer` today; some will move to `require`
        // before others upgrade at all.
        for theirs in [Mode::Offer, Mode::Require] {
            // This build dials, the released node listens.
            let ours = Arc::new(MeshSecurity::ephemeral(Mode::Offer, NET, None));
            let peer = Arc::new(released::MeshSecurity::ephemeral(released_mode(theirs), NET, None));
            let (ours_id, peer_id) = (ours.identity_id().unwrap(), peer.identity_id().unwrap());
            let (cli, srv) = across(
                { let ours = ours.clone(); move |sock, dialed| handshake_outbound(sock, &ours, dialed) },
                { let peer = peer.clone(); move |sock| released::handshake_inbound(sock, &peer) },
            );
            let (Session::Sealed { sealer: mut cs, opener: mut co, peer: cp, .. }, mut csock) = cli.unwrap() else {
                panic!("this build, dialing a released {theirs:?} node, did not seal")
            };
            let (released::Session::Sealed { sealer: mut ss, opener: mut so, peer: sp, .. }, mut ssock) = srv.unwrap() else {
                panic!("a released {theirs:?} listener did not seal with this build")
            };
            assert_eq!((cp, sp), (peer_id, ours_id));
            cs.write_record(&mut csock, &[&frame_out]).unwrap();
            assert_eq!(so.read_record(&mut ssock, far()).unwrap(), frame_out);
            ss.write_record(&mut ssock, &[&frame_back[..1], &frame_back[1..]]).unwrap();
            assert_eq!(co.read_record(&mut csock, far()).unwrap(), frame_back);

            // The released node dials, this build listens.
            let (cli, srv) = across(
                { let peer = peer.clone(); move |sock, dialed| released::handshake_outbound(sock, &peer, dialed) },
                { let ours = ours.clone(); move |sock| handshake_inbound(sock, &ours) },
            );
            let (released::Session::Sealed { sealer: mut cs, opener: mut co, peer: cp, .. }, mut csock) = cli.unwrap() else {
                panic!("a released {theirs:?} dialer did not seal with this build")
            };
            let (Session::Sealed { sealer: mut ss, opener: mut so, peer: sp, .. }, mut ssock) = srv.unwrap() else {
                panic!("this build, dialed by a released {theirs:?} node, did not seal")
            };
            assert_eq!((cp, sp), (ours_id, peer_id));
            cs.write_record(&mut csock, &[&frame_out]).unwrap();
            assert_eq!(so.read_record(&mut ssock, far()).unwrap(), frame_out);
            ss.write_record(&mut ssock, &[&frame_back]).unwrap();
            assert_eq!(co.read_record(&mut csock, far()).unwrap(), frame_back);
        }
    }

    #[test]
    fn offer_and_a_released_node_fall_back_to_plain_exactly_as_two_released_nodes_do() {
        use std::io::Read;
        let legacy_frame = [9u8, 0, 0, 0, 0x03, 0, 0, 0, 0, 0, 0, 0, 0];
        // A released `plain` node dials: it sends a legacy frame and nothing
        // else. This build in `offer` takes it as a plain session and has
        // consumed none of its bytes.
        let ours = Arc::new(MeshSecurity::ephemeral(Mode::Offer, NET, None));
        let (cli, srv) = across(
            move |sock, dialed| {
                let session = released::handshake_outbound(sock, &released::MeshSecurity::plain(), dialed)?;
                assert!(matches!(session, released::Session::Plain));
                sock.write_all(&legacy_frame)
            },
            move |sock| handshake_inbound(sock, &ours),
        );
        cli.unwrap();
        let (session, mut sock) = srv.unwrap();
        assert!(matches!(session, Session::Plain));
        let mut got = [0u8; 13];
        sock.read_exact(&mut got).unwrap();
        assert_eq!(got, legacy_frame);

        // This build dials a released `plain` node: the first four bytes it
        // sends are the magic, which that node reads as a frame length it
        // refuses, and it closes. The dialer sees the close as the kind of
        // error `net.rs` turns into a plain retry; the released `offer`
        // dialer gets the same kind from the same listener.
        let closes_on_the_magic = |sock: &mut TcpStream| -> io::Result<()> {
            assert!(matches!(released::handshake_inbound(sock, &released::MeshSecurity::plain())?, released::Session::Plain));
            let mut len = [0u8; 4];
            sock.read_exact(&mut len)?;
            assert_eq!(len, released::MAGIC);
            assert!(u32::from_le_bytes(len) as usize > crate::codec::MAX_FIELD_LEN);
            sock.shutdown(std::net::Shutdown::Both)
        };
        let ours = MeshSecurity::ephemeral(Mode::Offer, NET, None);
        let (cli, srv) = across(move |sock, dialed| handshake_outbound(sock, &ours, dialed), closes_on_the_magic);
        let theirs = released::MeshSecurity::ephemeral(released::Mode::Offer, NET, None);
        let (released_cli, released_srv) = across(move |sock, dialed| released::handshake_outbound(sock, &theirs, dialed), closes_on_the_magic);
        assert!(srv.is_ok() && released_srv.is_ok());
        let (ours, theirs) = (cli.err().expect("no session"), released_cli.err().expect("no session"));
        let closed = |e: &io::Error| matches!(e.kind(),
            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe);
        assert!(closed(&ours) && closed(&theirs), "{ours} / {theirs}");
    }

    /// Everything the two ends of one handshake put on the wire, by
    /// direction, taken by a relay that changes nothing.
    fn recorded<C, S>(
        dial: impl FnOnce(&mut TcpStream, &str) -> io::Result<C>,
        listen: impl FnOnce(&mut TcpStream) -> io::Result<S> + Send + 'static,
    ) -> (Vec<u8>, Vec<u8>)
    where
        S: Send + 'static,
    {
        use std::io::Read;
        use std::net::Shutdown;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = listener.local_addr().unwrap();
        let relay = TcpListener::bind("127.0.0.1:0").unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            listen(&mut s).map(|x| (x, s))
        });
        fn pump(mut from: TcpStream, mut to: TcpStream) -> std::thread::JoinHandle<Vec<u8>> {
            std::thread::spawn(move || {
                let mut seen = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = match from.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    seen.extend_from_slice(&buf[..n]);
                    if to.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                let _ = to.shutdown(Shutdown::Both);
                let _ = from.shutdown(Shutdown::Both);
                seen
            })
        }
        let on_path = std::thread::spawn(move || {
            let (down, _) = relay.accept().unwrap();
            let up = TcpStream::connect(target).unwrap();
            let to_listener = pump(down.try_clone().unwrap(), up.try_clone().unwrap());
            let to_dialer = pump(up, down);
            (to_listener.join().unwrap(), to_dialer.join().unwrap())
        });
        let mut c = TcpStream::connect(relay_addr).unwrap();
        let cli = dial(&mut c, &relay_addr.to_string());
        let srv = srv.join().unwrap();
        assert!(cli.is_ok() && srv.is_ok(), "the handshake under record did not complete");
        // Both ends are done with the handshake; closing them stops the relay.
        drop((c, srv));
        on_path.join().unwrap()
    }

    #[test]
    fn offer_puts_on_the_wire_what_the_released_node_puts_there() {
        let ours = || Arc::new(MeshSecurity::ephemeral(Mode::Offer, NET, None));
        let theirs = || Arc::new(released::MeshSecurity::ephemeral(released::Mode::Offer, NET, None));
        let ours_dials = |sec: Arc<MeshSecurity>| move |sock: &mut TcpStream, dialed: &str| handshake_outbound(sock, &sec, dialed);
        let ours_listens = |sec: Arc<MeshSecurity>| move |sock: &mut TcpStream| handshake_inbound(sock, &sec);
        let theirs_dial = |sec: Arc<released::MeshSecurity>| move |sock: &mut TcpStream, dialed: &str| released::handshake_outbound(sock, &sec, dialed);
        let theirs_listen = |sec: Arc<released::MeshSecurity>| move |sock: &mut TcpStream| released::handshake_inbound(sock, &sec);

        let reference = recorded(theirs_dial(theirs()), theirs_listen(theirs()));
        let runs = [
            ("released to released, again", recorded(theirs_dial(theirs()), theirs_listen(theirs()))),
            ("this build to released", recorded(ours_dials(ours()), theirs_listen(theirs()))),
            ("released to this build", recorded(theirs_dial(theirs()), ours_listens(ours()))),
            ("this build to this build", recorded(ours_dials(ours()), ours_listens(ours()))),
        ];
        // The dialer sends msg1 and one sealed identity record, the listener
        // msg2 and one sealed identity record, and neither sends anything
        // else. Keys, nonces, ciphertexts and signatures are fresh on every
        // handshake, the second released run included; what a build decides
        // is the layout, the lengths and the fixed fields, and those are
        // compared byte for byte.
        let record = 4 + auth_len() + TAG_LEN;
        assert_eq!((reference.0.len(), reference.1.len()), (msg1_len() + record, msg2_len() + record));
        let fixed = |(to_listener, to_dialer): &(Vec<u8>, Vec<u8>)| {
            (
                to_listener.len(),
                to_dialer.len(),
                // "BPQ1", version, genesis id.
                to_listener[..37].to_vec(),
                // "BPQ1", version.
                to_dialer[..5].to_vec(),
                // Length prefixes of the two sealed identity records.
                to_listener[msg1_len()..msg1_len() + 4].to_vec(),
                to_dialer[msg2_len()..msg2_len() + 4].to_vec(),
            )
        };
        for (what, run) in &runs {
            assert_eq!(fixed(run), fixed(&reference), "{what}");
        }
        let mut expected = MAGIC.to_vec();
        expected.push(VERSION);
        expected.extend_from_slice(&NET);
        assert_eq!(reference.0[..37], expected[..]);
        assert_eq!(reference.0[msg1_len()..msg1_len() + 4], ((auth_len() + TAG_LEN) as u32).to_le_bytes());
    }

    // ── FIPS 203 section 7.2: the modulus check on the encapsulation key ────
    //
    // The released node (`0067547f`) does not make this check. Adding it
    // changes nothing between honest nodes, because no conforming key
    // generator emits a coefficient that is not reduced; the tests below
    // show the refusal, NIST's own verdicts, and that released nodes still
    // connect in both roles.

    /// NIST ACVP sample vectors for the encapsulation-key check, ten keys
    /// per parameter set. Provenance: `tests/fixtures/mesh/PROVENANCE.md`.
    const ACVP_KEY_CHECK: &str = include_str!("../tests/fixtures/mesh/acvp-mlkem-encapsulation-key-check.txt");

    struct AcvpKeyCheck {
        parameter_set: &'static str,
        tc_id: u32,
        valid: bool,
        ek: Vec<u8>,
    }

    fn acvp_key_check_cases() -> Vec<AcvpKeyCheck> {
        // The fixture is the extract recorded in PROVENANCE.md, not a file
        // that drifted.
        let digest = Sha3_256::digest(ACVP_KEY_CHECK.as_bytes());
        assert_eq!(crate::codec::hex(&digest), "a56ba2709b1b109ea101d540a6ee8d0ac92deab06025f3febc333006f938ac6c");
        ACVP_KEY_CHECK
            .lines()
            .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
            .map(|line| {
                let fields: Vec<&'static str> = line.split(' ').collect();
                assert_eq!(fields.len(), 5, "{line}");
                AcvpKeyCheck {
                    parameter_set: fields[0],
                    tc_id: fields[1].parse().expect("tcId"),
                    valid: match fields[2] {
                        "valid" => true,
                        "invalid" => false,
                        other => panic!("verdict `{other}`"),
                    },
                    ek: crate::codec::unhex(fields[4]).expect("hex key"),
                }
            })
            .collect()
    }

    /// Coefficient `index` of an encoded ML-KEM key (`ByteEncode12`: two
    /// 12-bit coefficients in three bytes).
    fn coefficient(ek: &[u8], index: usize) -> u16 {
        let at = index / 2 * 3;
        if index % 2 == 0 {
            u16::from(ek[at]) | (u16::from(ek[at + 1] & 0x0f) << 8)
        } else {
            u16::from(ek[at + 1] >> 4) | (u16::from(ek[at + 2]) << 4)
        }
    }

    fn set_coefficient(ek: &mut [u8], index: usize, value: u16) {
        assert!(value < 4096, "a coefficient has 12 bits");
        let at = index / 2 * 3;
        if index % 2 == 0 {
            ek[at] = (value & 0xff) as u8;
            ek[at + 1] = (ek[at + 1] & 0xf0) | (value >> 8) as u8;
        } else {
            ek[at + 1] = (ek[at + 1] & 0x0f) | (((value & 0x0f) as u8) << 4);
            ek[at + 2] = (value >> 4) as u8;
        }
        assert_eq!(coefficient(ek, index), value);
    }

    #[test]
    fn the_modulus_check_refuses_exactly_the_keys_with_a_coefficient_not_below_q() {
        use pqcrypto_mlkem::mlkem1024;
        let honest_768 = mlkem768::keypair().0.as_bytes().to_vec();
        let honest_1024 = mlkem1024::keypair().0.as_bytes().to_vec();
        assert_eq!((honest_768.len(), honest_1024.len()), (1184, 1568));
        for honest in [honest_768, honest_1024] {
            assert!(mlkem_encapsulation_key_is_canonical(&honest));
            let coefficients = (honest.len() - MLKEM_SEED_LEN) / 3 * 2;
            assert!(coefficients == 768 || coefficients == 1024);
            // Both halves of a three-byte group, at the start, in the
            // middle and at the end of the key.
            for index in [0, 1, 2, coefficients / 2 - 1, coefficients / 2, coefficients - 2, coefficients - 1] {
                for not_below_q in [3329u16, 3330, 4095] {
                    let mut bad = honest.clone();
                    set_coefficient(&mut bad, index, not_below_q);
                    assert!(!mlkem_encapsulation_key_is_canonical(&bad), "coefficient {index} = {not_below_q} accepted");
                }
                for below_q in [0u16, 1, 3328] {
                    let mut good = honest.clone();
                    set_coefficient(&mut good, index, below_q);
                    assert!(mlkem_encapsulation_key_is_canonical(&good), "coefficient {index} = {below_q} refused");
                }
            }
            // The last 32 bytes are a seed, not coefficients: any value.
            let mut seed = honest.clone();
            let seed_at = seed.len() - MLKEM_SEED_LEN;
            seed[seed_at..].fill(0xff);
            assert!(mlkem_encapsulation_key_is_canonical(&seed));
            // The length is the caller's check; what the function refuses
            // on its own is a string that is not a seed after whole
            // three-byte groups.
            assert!(!mlkem_encapsulation_key_is_canonical(&honest[..MLKEM_SEED_LEN - 1]));
            assert!(!mlkem_encapsulation_key_is_canonical(&honest[1..]));
            assert!(!mlkem_encapsulation_key_is_canonical(&honest[2..]));
            assert!(!mlkem_encapsulation_key_is_canonical(&[]));
        }
    }

    /// A dialer that sends a version 1 `msg1` carrying `ek` as its ML-KEM
    /// key, then only listens. Returns the bytes the responder sent back
    /// before the connection ended, and the responder's error. (It always
    /// ends in one: this dialer never sends an identity record.)
    fn responder_given_key(ek: &[u8], sec: Arc<MeshSecurity>) -> (Vec<u8>, io::Error) {
        use std::io::Read;
        assert_eq!(ek.len(), mlkem768::public_key_bytes());
        let network = sec.network;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            handshake_inbound(&mut s, &sec).err().expect("a dialer that never authenticates got a session")
        });
        let mut c = TcpStream::connect(addr).unwrap();
        let x_secret = x25519_dalek::EphemeralSecret::random_from_rng(rand_core::OsRng);
        let mut msg1 = Vec::with_capacity(msg1_len());
        msg1.extend_from_slice(&MAGIC);
        msg1.push(VERSION);
        msg1.extend_from_slice(&network);
        msg1.extend_from_slice(x25519_dalek::PublicKey::from(&x_secret).as_bytes());
        msg1.extend_from_slice(ek);
        msg1.extend_from_slice(&random_nonce().unwrap());
        assert_eq!(msg1.len(), msg1_len());
        c.write_all(&msg1).unwrap();
        // A responder that accepted the key answers `msg2` and its sealed
        // identity record, then waits for the dialer's; one that refused
        // closes without a byte.
        let whole_reply = msg2_len() + 4 + auth_len() + TAG_LEN;
        let mut reply = Vec::new();
        let mut buf = [0u8; 4096];
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        while reply.len() < whole_reply {
            match c.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => reply.extend_from_slice(&buf[..n]),
            }
        }
        // Hanging up is what ends the responder's wait.
        drop(c);
        (reply, srv.join().unwrap())
    }

    #[test]
    fn the_responder_refuses_a_key_with_a_coefficient_not_below_q_before_any_reply() {
        let whole_reply = msg2_len() + 4 + auth_len() + TAG_LEN;
        for mode in [Mode::Require, Mode::Offer] {
            let node = || Arc::new(MeshSecurity::ephemeral(mode, NET, None));
            let honest = mlkem768::keypair().0.as_bytes().to_vec();

            // Control: the same dialer with the key untouched is answered.
            let (reply, error) = responder_given_key(&honest, node());
            assert_eq!(reply.len(), whole_reply, "{mode:?}: an honest key was not answered");
            assert_eq!(reply[..5], [MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], VERSION]);
            assert!(!kem_key_refusal(&error), "{mode:?}: {error}");

            for (index, value) in [(0usize, 3329u16), (1, 3329), (300, 3330), (766, 4095), (767, 3329)] {
                let mut bad = honest.clone();
                set_coefficient(&mut bad, index, value);
                let (reply, error) = responder_given_key(&bad, node());
                assert!(kem_key_refusal(&error), "{mode:?}: coefficient {index} = {value} was not refused for the key: {error}");
                assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                assert!(error.to_string().contains("FIPS 203 section 7.2"), "{error}");
                // Refused before `msg2`: nothing was encapsulated, signed
                // or sent for this key.
                assert!(reply.is_empty(), "{mode:?}: {} bytes were sent before the refusal", reply.len());
            }
            // The largest reduced value and zero are valid encodings.
            for (index, value) in [(0usize, 3328u16), (767, 3328), (300, 0)] {
                let mut edge = honest.clone();
                set_coefficient(&mut edge, index, value);
                let (reply, error) = responder_given_key(&edge, node());
                assert_eq!(reply.len(), whole_reply, "{mode:?}: coefficient {index} = {value} was refused: {error}");
                assert!(!kem_key_refusal(&error), "{error}");
            }
        }
        // The refusal is told apart from every other one.
        assert!(!kem_key_refusal(&io::Error::new(io::ErrorKind::InvalidData, "mesh: bad ML-KEM key")));
        assert!(!kem_key_refusal(&io::Error::new(io::ErrorKind::PermissionDenied, PlainPeerRefused)));
    }

    #[test]
    fn nist_acvp_encapsulation_key_check_vectors_get_nists_verdict() {
        let cases = acvp_key_check_cases();
        assert_eq!(cases.len(), 20);
        let whole_reply = msg2_len() + 4 + auth_len() + TAG_LEN;
        for (parameter_set, ek_len) in [("ML-KEM-768", 1184usize), ("ML-KEM-1024", 1568)] {
            let set: Vec<&AcvpKeyCheck> = cases.iter().filter(|case| case.parameter_set == parameter_set).collect();
            assert_eq!(set.len(), 10, "{parameter_set}");
            assert_eq!(set.iter().filter(|case| case.valid).count(), 5, "{parameter_set}");
            for case in set {
                assert_eq!(case.ek.len(), ek_len, "{parameter_set} tcId {}", case.tc_id);
                assert_eq!(
                    mlkem_encapsulation_key_is_canonical(&case.ek),
                    case.valid,
                    "{parameter_set} tcId {}: NIST says {}",
                    case.tc_id,
                    if case.valid { "valid" } else { "invalid" },
                );
            }
        }
        // The same verdicts through the version 1 responder, which is where
        // an ML-KEM-768 key from a peer is used.
        for case in cases.iter().filter(|case| case.parameter_set == "ML-KEM-768") {
            let (reply, error) = responder_given_key(&case.ek, Arc::new(MeshSecurity::ephemeral(Mode::Require, NET, None)));
            assert_eq!(kem_key_refusal(&error), !case.valid, "tcId {}: {error}", case.tc_id);
            assert_eq!(reply.len(), if case.valid { whole_reply } else { 0 }, "tcId {}", case.tc_id);
        }
    }

    #[test]
    fn honest_keys_pass_the_modulus_check_and_released_nodes_connect_in_both_roles() {
        // Keys from the generator this node and the released node use.
        for _ in 0..200 {
            assert!(mlkem_encapsulation_key_is_canonical(mlkem768::keypair().0.as_bytes()));
        }
        let ours = |mode| Arc::new(MeshSecurity::ephemeral(mode, NET, None));
        let theirs = |mode| Arc::new(released::MeshSecurity::ephemeral(released_mode(mode), NET, None));
        let key_in = |to_listener: &[u8]| to_listener[37 + X25519_LEN..37 + X25519_LEN + mlkem768::public_key_bytes()].to_vec();
        for round in 0..6 {
            for mode in [Mode::Offer, Mode::Require] {
                // The released node dials: its key reaches this build's
                // responder, the side that now checks it. `recorded` fails
                // unless both ends complete the handshake.
                let (released_dialer, this_listener) = (theirs(mode), ours(mode));
                let (to_listener, _) = recorded(
                    move |sock: &mut TcpStream, dialed: &str| released::handshake_outbound(sock, &released_dialer, dialed),
                    move |sock: &mut TcpStream| handshake_inbound(sock, &this_listener),
                );
                assert!(mlkem_encapsulation_key_is_canonical(&key_in(&to_listener)), "round {round} {mode:?}: a released dialer's key");

                // This build dials a released responder: the dialer is
                // unchanged, and the key it sends is one this build's own
                // responder accepts.
                let (this_dialer, released_listener) = (ours(mode), theirs(mode));
                let (to_listener, _) = recorded(
                    move |sock: &mut TcpStream, dialed: &str| handshake_outbound(sock, &this_dialer, dialed),
                    move |sock: &mut TcpStream| released::handshake_inbound(sock, &released_listener),
                );
                assert!(mlkem_encapsulation_key_is_canonical(&key_in(&to_listener)), "round {round} {mode:?}: this build's key");
            }
        }
    }
}
