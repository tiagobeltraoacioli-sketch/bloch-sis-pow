// SPDX-License-Identifier: AGPL-3.0-or-later

//! The production network layer: libp2p + gossipsub, with the Genesis-3
//! incident record carried over rather than re-learned.
//!
//! `net.rs` is the devnet transport — a TCP full mesh with no relay logic, no
//! scoring and no admission control. It proved the consensus (a 64-validator,
//! 5-host devnet finalized on it), and it stays available behind
//! `--transport devnet`. This module is what a public network needs instead.
//!
//! ## What was ported, and from where
//!
//! Everything below that reads like an over-explained constant is a scar. The
//! source is the Genesis-3 node's `src/network/mod.rs` + `src/network/sync_rr.rs`,
//! which run on mainnet:
//!
//! - **No `add_explicit_peer()`, ever** (2026-08-07 mesh defect (a)). An
//!   "explicit peer" in gossipsub is DELIBERATELY EXCLUDED from mesh
//!   construction: libp2p-gossipsub 0.49.5 `behaviour.rs:2224` filters graft
//!   candidates with `!explicit_peers.contains(peer)`, and `:1395` answers an
//!   incoming GRAFT from an explicit peer by PRUNING it on every topic.
//!   Marking every connection explicit made the mesh permanently unbuildable:
//!   "Mesh low. Topic contains: 0" forever, `publish()` →
//!   `NoPeersSubscribedToTopic`, and the producer's blocks never left the box.
//!   The connection handler here therefore does *nothing* to gossipsub — the
//!   behaviour learns about peers by itself.
//!
//! - **No `..Default::default()` in [`TopicScoreParams`]** (2026-08-07 mesh
//!   defect (b)). The default ships P3 `mesh_message_deliveries_weight = -1.0`
//!   with `threshold = 20.0` and `activation = 5s`. Five seconds after a peer
//!   grafts, gossipsub charges `-1.0 × (20 − delivered)² × topic_weight`. A
//!   30 s slot chain delivers 0 in that window, so every peer took ≈ −400
//!   summed across topics — exactly `graylist_threshold`. Every peer that
//!   grafted was guaranteed to be pruned within seconds. [`topic_params`]
//!   therefore writes **every field explicitly**; the struct literal has no
//!   `..Default::default()` tail, so adding a field upstream breaks the build
//!   instead of silently re-arming the penalty. [`score_params_have_no_p3`]
//!   pins it.
//!
//! - **[`MAX_YAMUX_STREAMS`] must exceed [`MAX_CONCURRENT_SYNC_STREAMS`]**.
//!   yamux does not backpressure at its substream cap, it KILLS the connection
//!   ("maximum number of streams reached" → disconnect). A node catching up
//!   opens a burst of sync substreams and the transport drops the very peer it
//!   is syncing from. Pinned by a `const` assertion below.
//!
//! - **[`REGOSSIP_SUPPRESS_TTL`] ≥ [`DUPLICATE_CACHE_TIME`]**. The message id
//!   is a content hash, so a re-publish inside the duplicate window is refused
//!   by gossipsub *locally* anyway — after paying the encode and the hash of a
//!   multi-hundred-KB body. A shorter suppression window is pure waste. Also
//!   pinned by a `const` assertion.
//!
//! ## What is new here, and deliberate
//!
//! - **A protocol prefix of its own.** Genesis-4 speaks
//!   `/bloch-g4/meshsub/1.1.0`, `/bloch-g4/sync/1` and identify
//!   `/bloch-g4/1.0.0`; Genesis-3 speaks `/meshsub/1.1.0`, `/bloch/sync/1` and
//!   `/bloch-sis/1.0.0`. Multistream-select finds no common protocol, so a
//!   Genesis-4 node cannot join a Genesis-3 mesh by accident even if someone
//!   points it at one. The topic names differ too (`bloch-g4/…` vs `bloch/…`),
//!   which is the second, independent barrier.
//!
//! - **`gossip.rs` is wired.** Gossipsub runs with `validate_messages()`, so
//!   nothing is relayed until the node says so. Attestations go to the engine
//!   carrying an [`Origin`]; the engine runs
//!   [`AttestationPool::process`](bloch_pos_committee::gossip::AttestationPool::process)
//!   and maps the returned [`GossipDecision`](bloch_pos_committee::gossip::GossipDecision)
//!   back through [`Handle::report`] onto
//!   `report_message_validation_result`. That is the contract the pure
//!   module's own docs state, and the reason `Ignore` and `Reject` are
//!   different types there: only `Reject` may ever feed a peer penalty.
//!
//! - **Sync is a directed pull, never a broadcast.** `get-blocks` is the one
//!   request the devnet transport had; here it is a `/bloch-g4/sync/1`
//!   request-response to a small set of chosen peers, not a mesh broadcast.
//!   The Genesis-3 root cause is on the record: sweeping IBD fetches onto the
//!   gossip topic produced O(peers × blocks) amplification that saturated the
//!   send queue and stalled the chain. Responses are capped
//!   ([`MAX_SYNC_BLOCKS`], [`MAX_SYNC_FRAME`]) so no peer can answer a small
//!   question with a history dump — the 2026-08-09 backfill flood, where one
//!   stale node pushed 1,270 old blocks and stopped production network-wide,
//!   is structurally unavailable over this path.
//!
//! ## Cold start: a new node builds its own state, from genesis
//!
//! This is a first-class requirement, not a consequence, and it is the
//! question an exchange asks before it will credit a deposit: *can we run a
//! node that verifies the chain itself, or must someone hand us a database?*
//!
//! On Genesis-3 the honest answer is no, permanently: `docs/CARRYOVER.md`
//! states that syncing from genesis is unsupported, and the block bodies a
//! from-scratch sync would need were dropped from the whole network before the
//! retention fix. Nothing can bring them back. A node bootstrapped from the
//! producer's datadir has verified nothing, and its confirmation counts mean
//! nothing.
//!
//! Genesis-4 starts clean, and this transport is built so that stays true:
//!
//! - A node with **only the genesis manifest** and an empty data dir asks its
//!   peers for everything after slot 0 and walks forward. Every block it
//!   receives goes through the same `Transition::apply_block` the producer
//!   ran — signatures, state root, body root, attestation quorum, all of it.
//!   Nothing about "this came from sync" makes validation lighter; the sync
//!   path feeds `NetEvent::Block`, exactly like gossip does (with
//!   `Origin::none`: there is no gossip message to report a verdict on).
//! - Because one answer is capped at [`MAX_SYNC_BLOCKS`], a cold node's
//!   request is **paginated**: a full page is immediately followed by a
//!   request for the next one, from the same peer, until a short page says the
//!   peer has no more. That is what makes "ask from genesis" work rather than
//!   merely be accepted. [`MAX_PAGES_WITHOUT_PROGRESS`] bounds the loop so a
//!   peer feeding blocks the engine will not apply cannot page forever.
//! - The serving side serves its **whole** block log, so a request for
//!   `after_slot = 0` is answered from the beginning of the chain. There is no
//!   "recent blocks only" fast path, and there is no datadir-donation path.
//!   It does not *read* the whole log to do it: `store::Store::blocks_after`
//!   finds the window through the `blocks.idx` slot → offset index, so the
//!   work of answering is proportional to the page served and not to the
//!   length of the chain.
//! - **What one peer may make this node do is bounded on the serving side
//!   too**, by [`SYNC_ANSWERS_PER_SEC`]/[`SYNC_ANSWER_BURST`] and
//!   [`MAX_INFLIGHT_SYNC_PER_PEER`] (held until the answer is WRITTEN, not
//!   merely built) and, across all peers, by
//!   [`MAX_PENDING_SYNC_RESPONSE_BYTES`]. Capping the SIZE of an answer
//!   ([`MAX_SYNC_BLOCKS`], [`MAX_SYNC_FRAME`]) never bounded their NUMBER:
//!   before those limits a peer could ask again as fast as it liked, on up to
//!   [`MAX_CONCURRENT_SYNC_STREAMS`] substreams, and each eight-byte question
//!   started a blocking-pool task against the log.
//!
//! **The trust boundary, stated plainly (do not bury this).** Downloading and
//! validating every block proves the chain is *internally* valid; it does not
//! by itself prove it is *the* chain, because a set of validators that has
//! already withdrawn its stake can sign an alternative history at no cost —
//! the long-range problem every proof-of-stake system has. Genesis-4's answer
//! is weak subjectivity (`ws_boot`, `BLOCH-WEAK-SUBJECTIVITY.md`), and it has
//! exactly two regimes:
//!
//! 1. **While the chain is younger than
//!    [`WS_PERIOD_EPOCHS`](bloch_pos_committee::ws::WS_PERIOD_EPOCHS) —
//!    2016 epochs, ≈ 22.4 days at the 30 s cadence — a fresh node needs
//!    nothing but the genesis manifest.** The genesis block is its own
//!    subjectivity anchor, no signature from anyone is required, and cold sync
//!    is fully trustless.
//! 2. **After that, a node with an empty database requires a signed
//!    checkpoint** (`--ws-checkpoint` + `--ws-signer-set`) and refuses to sync
//!    without one. That is a real trust input and it is named as one: the node
//!    trusts the checkpoint signers for the single fact of *which* finalized
//!    root is real at one epoch. It does **not** trust them for state — every
//!    block after the anchor is still downloaded and revalidated locally, and
//!    a checkpoint that contradicts finality this node reached on its own is
//!    an alarm that cannot reorganize it (`enforce_ws_anchor`).
//!
//! The distance between (2) and "copy the producer's datadir" is the whole
//! point: 32 bytes an operator can compare against independent publication
//! channels, versus a database whose contents nobody verified.
//!
//! ## What this module does NOT do (say it here, not in a status meeting)
//!
//! - **The transport handshake is Noise (X25519), not the Genesis-3 Kyber768
//!   upgrade.** `src/transport/` in the Genesis-3 tree implements a hybrid PQ
//!   handshake; porting it means copying ~1,500 lines that depend on that
//!   crate's `crate::crypto`, and doing that badly is worse than not doing it.
//!   Consensus signatures are unaffected — blocks and attestations are hybrid
//!   ML-DSA-65 ‖ Falcon-1024 either way, and this node verifies them itself.
//!   What is exposed is *transport* confidentiality against a
//!   harvest-now-decrypt-later adversary. Named as the next piece of work.
//!
//! - **Transactions are relayed on decodability, not on validity.** That
//!   relay decision is taken at the edge (does it decode?), because gating it
//!   on the full state transition would put a consensus round-trip in front of
//!   every forward.
//!
//!   **Blocks no longer are.** They used to be, and the entry that stood here
//!   said so and named the fix: "closing that needs the engine's verdict on
//!   the block path too, the same shape as the attestation path." That is what
//!   the block arm of [`on_gossip`] now does — it carries an [`Origin`] and
//!   stays silent until `Engine::ingest_judged` answers, so a header that does
//!   not commit to its body, a body this build cannot decode, or a
//!   `header.slot` past the node's horizon is dropped without being amplified
//!   and IS charged to the forwarding peer. The relay condition is still
//!   structural soundness, not full validity: a block on a losing branch or
//!   one whose parent has not landed is honest and must keep propagating.
//!
//! - **Attestations get the full `gossip.rs` treatment** — the pool's own
//!   `GossipDecision`, not merely a structural check.
//!
//! - **No peer persistence, no PEX, no DNS seeds, no mDNS.** Peers come from
//!   `--p2p-peer` and are re-dialled on a timer. `known_peers.json`, peer
//!   exchange and its whole hardening surface (rate limits, address
//!   validation, the canonical-address idempotency fix) are Genesis-3 code
//!   that is not ported yet.
//!
//! - **The engine channel is admission-bounded before its first hop.** Source
//!   reservations and a shared encoded-byte/event budget survive forwarding
//!   through processing. Overload can shed a page; sync from the applied head
//!   remains the recovery path, not a promise of lossless delivery. Directed
//!   outgoing sync also shares one request window across all three callers.


use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Sender as EngineSender;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures::prelude::*;
use libp2p::gossipsub::{
    self, IdentTopic, MessageAcceptance, MessageAuthenticity, MessageId, PeerScoreParams,
    PeerScoreThresholds, TopicScoreParams, ValidationMode,
};
use libp2p::request_response::{self, Codec as RrCodec, Config as RrConfig, ProtocolSupport};
use libp2p::swarm::{ConnectionId, SwarmEvent};
use libp2p::{identify, identity, noise, yamux, PeerId, StreamProtocol, SwarmBuilder};

/// Re-exported so the composition root can parse `--p2p-listen`/`--p2p-peer`
/// without depending on libp2p directly.
pub use libp2p::Multiaddr;

use crate::net::NetEvent;
mod sync_requests;

// ── Protocol identity: a Genesis-4 node must never speak to a Genesis-3 one ──

/// Gossipsub protocol prefix. The negotiated protocol becomes
/// `/bloch-g4/meshsub/1.1.0`; Genesis-3 runs the library default
/// `/meshsub/1.1.0`. Multistream-select finds no overlap, so the two networks
/// cannot form a mesh even when pointed at each other.
pub const GOSSIP_PROTOCOL_PREFIX: &str = "/bloch-g4";

/// Identify protocol. Distinct from Genesis-3's `/bloch-sis/1.0.0`.
pub const IDENTIFY_PROTOCOL: &str = "/bloch-g4/1.0.0";

/// Directed sync protocol. Distinct from Genesis-3's `/bloch/sync/1`.
pub const SYNC_PROTOCOL: StreamProtocol = StreamProtocol::new("/bloch-g4/sync/1");

/// Block gossip topic. Genesis-3 uses `bloch/blocks/1`.
pub const TOPIC_BLOCKS: &str = "bloch-g4/blocks/1";
/// Attestation gossip topic. Genesis-3 has no equivalent — it is proof of work.
pub const TOPIC_ATTESTATIONS: &str = "bloch-g4/attestations/1";
/// Transaction gossip topic. Genesis-3 uses `bloch/txs/1`.
pub const TOPIC_TXS: &str = "bloch-g4/txs/1";

// ── Bounds that are load-bearing, each pinned by an assertion ────────────────

/// Largest gossip frame. This is smaller than the maximum consensus-valid
/// body; local producers therefore pack to MAX_PROPOSAL_ENVELOPE_BYTES.
/// Increasing receive limits or supporting older oversized blocks needs a
/// separately qualified transport migration, not a consensus gate change.
pub const MAX_GOSSIP_BYTES: usize = 4 * 1024 * 1024;
/// Producer payload allowance with room for topic/author/transport framing.
pub(crate) const MAX_PROPOSAL_ENVELOPE_BYTES: usize = MAX_GOSSIP_BYTES.saturating_sub(1024);

/// Gossipsub's duplicate-cache retention. See [`REGOSSIP_SUPPRESS_TTL`].
pub const DUPLICATE_CACHE_TIME: Duration = Duration::from_secs(30);

/// How long this node suppresses re-publishing a block it has already
/// published or received.
///
/// MUST be `>= DUPLICATE_CACHE_TIME`. The message id is a content hash, so a
/// re-publish inside the duplicate window is refused by gossipsub locally
/// (`PublishError::Duplicate`) *after* the encode and the hash have been paid.
/// A shorter window is a band of guaranteed waste — Genesis-3 shipped 10 s
/// against a 30 s cache and measured exactly that.
pub const REGOSSIP_SUPPRESS_TTL: Duration = Duration::from_secs(30);

/// Maximum distinct block IDs retained solely to suppress local re-gossip.
/// At capacity, a new ID is treated as fresh but not remembered: hostile
/// churn cannot displace already-retained suppression state.
const RECENT_BLOCKS_MAX: usize = 4_096;

const _: () = assert!(
    REGOSSIP_SUPPRESS_TTL.as_secs() >= DUPLICATE_CACHE_TIME.as_secs(),
    "re-gossip suppression shorter than the duplicate cache is pure waste"
);

#[cfg(test)]
std::thread_local! {
    /// Test-only proof that the expiry hint skips premature full-map scans.
    static RECENT_BLOCK_EXPIRY_SCANS: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// Concurrent request-response substreams per connection before new inbound
/// streams are dropped. libp2p's default is 100; a node catching up opens a
/// burst well past that and then loses the peer's deliveries.
pub const MAX_CONCURRENT_SYNC_STREAMS: usize = 2048;

/// Yamux substream cap per connection.
///
/// MUST exceed [`MAX_CONCURRENT_SYNC_STREAMS`]. yamux does not backpressure at
/// the cap — it terminates the connection (`Action::Terminate` inbound,
/// `ConnectionError::TooManyStreams` outbound), logged as "maximum number of
/// streams reached" followed by a disconnect. Genesis-3 raised the rr cap to
/// 2048 while leaving `yamux::Config::default` at its 512, and node4 answered
/// with a 0↔3-peer connect/disconnect oscillation.
///
/// KNOWN TRADE-OFF, verified in libp2p-yamux 0.47's own source: any setter —
/// including `set_max_num_streams` — switches the muxer backend from yamux
/// 0.13 to 0.12 (the crate's `config_set_switches_to_v012` test pins this as
/// intended). There is no way to raise the 0.13 cap through the public API.
/// 0.12 speaks the same wire protocol, so this is a local choice, not a fork.
pub const MAX_YAMUX_STREAMS: usize = 4096;

const _: () = assert!(
    MAX_YAMUX_STREAMS > MAX_CONCURRENT_SYNC_STREAMS,
    "yamux would terminate the connection the sync layer is allowed to fill"
);

/// Blocks one sync response may carry. Bounds the answer to a `get-blocks`
/// so a peer cannot turn a small question into a history dump.
pub const MAX_SYNC_BLOCKS: usize = 128;

/// Byte ceiling on a sync frame, checked while building the response and again
/// while reading it.
pub const MAX_SYNC_FRAME: u64 = 8 * 1024 * 1024;

/// Peers a single `get-blocks` is directed at. Not one (a silent peer would
/// stall recovery), not all (that is the broadcast this replaces).
const SYNC_FANOUT: usize = 3;

/// Consecutive **full** sync pages this node will chase from one peer without
/// its own applied head advancing.
///
/// Pagination is what makes cold sync from genesis work: one answer is capped
/// at [`MAX_SYNC_BLOCKS`], so a node 400,000 blocks behind must ask again, and
/// again, and the honest way to do that is to ask the moment a full page
/// arrives rather than on the engine's 2-slot sync timer. The bound exists
/// because the same loop, unbounded, is a free amplifier for a peer serving
/// blocks that never apply: 64 × 128 = 8,192 blocks of no progress is the most
/// this node will pull before it stops asking that peer. Any real progress
/// resets the counter, so a genuine multi-year backfill is unaffected.
///
/// PER PEER (R1 A3-M3): the budget used to be one pair of counters shared by
/// every peer this node ever chased a page from, so a single peer that kept
/// answering full pages that never advanced the applied head (because they
/// were all on a branch this node's transition refuses) spent the ENTIRE
/// budget — the next peer to offer a genuine page found `pages_since_progress`
/// already at the cap and got nothing chased, even though ITS pages were
/// making real progress. [`Loop::may_chase_page`] now keys the counters by
/// [`libp2p::PeerId`] so one stalling peer cannot spend another's budget.
const MAX_PAGES_WITHOUT_PROGRESS: u32 = 64;

/// Distinct `Multiaddr`s [`Loop::dialed`] will remember, FIFO-evicted past the
/// cap (R1 A3-M5).
///
/// Every address is peer-CONTROLLED: it arrives via identify's
/// `info.listen_addrs`, which a peer fills in itself, and there is no cap on
/// how many a well-formed identify message may carry. Without a bound, one
/// peer advertising many addresses — or many short-lived peers advertising a
/// few each — grows this map for the life of the process. "A few hundred" is
/// generous headroom over the default connected-peer count and allows several
/// remembered addresses per peer. The map is ALSO pruned of a peer's own
/// entries the moment its last connection closes (`Loop::forget_peer`), so a
/// stable mesh never gets close to the cap at all.
const MAX_DIALED_ADDRS: usize = 512;

// ── What one peer may make this node do (the serving side) ──────────────────
//
// [`MAX_PAGES_WITHOUT_PROGRESS`] bounds what this node will PULL. Nothing
// bounded what it would SERVE. `MAX_SYNC_BLOCKS` and `MAX_SYNC_FRAME` cap one
// answer's size, which is not the same thing: a peer could ask again
// immediately, as often as it liked, on up to
// [`MAX_CONCURRENT_SYNC_STREAMS`] substreams per connection, and every one of
// those questions was answered off the block log by a `spawn_blocking` task
// this node started on its behalf. Eight bytes to ask; a disk read and a
// blocking-pool slot to answer. That asymmetry is the amplifier.
//
// Two limits close it, and they close different halves:
//
//   * the **token bucket** bounds the RATE — how many questions a peer may
//     have answered per second, averaged, with a burst for the honest case;
//   * the **in-flight cap** bounds the CONCURRENCY — how many answers this
//     node is building OR STILL WRITING for one peer at one instant, which is
//     what actually consumes blocking-pool threads and memory. The slot is
//     held until libp2p reports the answer sent or failed: a built answer
//     waits in the inbound stream task for as long as the peer does not read
//     it (up to the request timeout), so a slot that came back when the build
//     finished bounded only the disk read and let a peer that asks without
//     reading pile up one multi-megabyte answer per admitted request.
//
// A third, global limit backs the per-peer one: [`MAX_PENDING_SYNC_RESPONSE_BYTES`]
// bounds the answer bytes outstanding across ALL peers, because the per-peer
// cap multiplies by however many identities connect.
//
// A refused request is answered with an empty page rather than dropped. The
// channel exists either way; an empty answer costs no disk and tells a
// well-behaved peer to come back on its sync timer, while dropping it would
// leave the asker waiting out a protocol timeout for no diagnostic gain.

/// Sustained `get-blocks` answers per peer, per second.
///
/// One answer is up to [`MAX_SYNC_BLOCKS`] blocks, so this is a sustained
/// 1,024 blocks/s to a single peer — comfortably above what a genuine cold
/// sync can apply, which is the number that matters: the limit must not be
/// reachable by an honest catch-up.
pub const SYNC_ANSWERS_PER_SEC: f64 = 8.0;

/// Burst of answers a peer may take before the sustained rate binds. Covers
/// the reconnect flurry (a peer redialling opens a walk per peer) without
/// letting a burst be a strategy.
pub const SYNC_ANSWER_BURST: f64 = 32.0;

/// Answers being built or awaiting write for ONE peer at one instant. Two,
/// not one: a peer may legitimately have its reconnect request and its
/// page-chase request open at the same moment, and its next question can
/// arrive before this node has processed `ResponseSent` for the previous
/// one. Anything past that is not a sync pattern.
pub const MAX_INFLIGHT_SYNC_PER_PEER: usize = 2;

/// Answer bytes this node will have outstanding — being built, or built and
/// not yet written to the peer — across ALL peers.
///
/// An admitted request reserves a whole [`MAX_SYNC_FRAME`] up front (its size
/// is unknown until the log is read), the reservation shrinks to the real
/// size once the answer is built, and it is returned when libp2p reports the
/// answer sent or failed. So this is a hard ceiling, not a high-water mark
/// checked after the fact: sixteen worst-case answers, 128 MiB. Honest sync
/// is far below it — a tip page is a few kilobytes and is written in
/// milliseconds — while peers that request and do not read can pin at most
/// this much for one request timeout. Past it, new requests are refused with
/// the same empty page as any other refusal.
pub const MAX_PENDING_SYNC_RESPONSE_BYTES: u64 = 16 * MAX_SYNC_FRAME;

/// One source address's share of [`MAX_PENDING_SYNC_RESPONSE_BYTES`].
///
/// Peer ids are free to mint, so the per-peer in-flight cap alone lets one
/// host under eight identities reserve the whole ceiling and keep every other
/// peer refused. Four worst-case answers is two peers each with a full
/// [`MAX_INFLIGHT_SYNC_PER_PEER`]: nodes behind one address that sync from
/// genesis together are served two full pages at a time each for two of
/// them, and the others are answered as soon as one of those is written.
/// Near the tip the limit is not felt: a built answer is charged at its real
/// size, a few kilobytes.
pub const MAX_PENDING_SYNC_SOURCE_BYTES: u64 = 4 * MAX_SYNC_FRAME;

/// What every source that is not one of the operator's own peers may hold of
/// [`MAX_PENDING_SYNC_RESPONSE_BYTES`] together. The remaining quarter is
/// only ever reserved by configured or dialled peers, so however the rest is
/// occupied, a configured peer that restarts is still answered.
pub const MAX_PENDING_SYNC_UNCONFIGURED_BYTES: u64 = 12 * MAX_SYNC_FRAME;

/// After an answer to a source times out unread, that source is refused for
/// this long: one request timeout, the time its answer was held for. Without
/// it the same source asks again at once and the bytes are never free. A
/// peer that reads its answers never sees this.
pub const SYNC_UNREAD_COOLDOWN: Duration = Duration::from_secs(30);

/// Sources remembered as cooling down; expired records are dropped first.
const MAX_COOLING_SYNC_SOURCES: usize = 1024;

const _: () = assert!(
    MAX_INFLIGHT_SYNC_PER_PEER < MAX_CONCURRENT_SYNC_STREAMS,
    "the in-flight cap must bite before the substream cap, or it does nothing"
);

/// Why a `get-blocks` was refused. Carried so the log (and the tests) can
/// tell the two limits apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncRefusal {
    /// Over [`SYNC_ANSWERS_PER_SEC`] once the burst is spent.
    RateLimited,
    /// Already [`MAX_INFLIGHT_SYNC_PER_PEER`] answers being built or written.
    TooManyInFlight,
    /// [`MAX_PENDING_SYNC_RESPONSE_BYTES`] of answers are already outstanding
    /// across all peers.
    ResponseBacklog,
    /// The peer's source address holds its share of the outstanding answers
    /// ([`MAX_PENDING_SYNC_SOURCE_BYTES`]), or an answer to it timed out
    /// unread less than [`SYNC_UNREAD_COOLDOWN`] ago.
    SourceBacklog,
}

#[derive(Debug)]
struct PeerSync {
    tokens: f64,
    last: Instant,
    inflight: usize,
    /// Set by [`SyncLimiter::forget`] when it ran while an answer was still
    /// being built for this peer (R3 M-7). Production calls `forget` exactly
    /// ONCE, from `ConnectionClosed` — there is no second disconnect event to
    /// retry the removal on. Without this flag the entry survived every
    /// disconnect that happened to race an in-flight answer: `forget` kept it
    /// (correctly, to keep the slot honest) but nothing ever removed it
    /// afterward, so `SyncLimiter::peers` grew by one per such peer for the
    /// life of the process. `release` — the only other thing touching
    /// `inflight` — now finishes the removal `forget` deferred.
    disconnect_pending: bool,
}

/// Proof that one `get-blocks` from one peer was **admitted**, and the only
/// key to the block log on the serving side.
///
/// [`SyncLimiter::begin`] is the only thing that mints one and it has no other
/// constructor, while [`read_sync_page`] — the single place the serving path
/// reads the log — takes one by reference. A future edit that answers a
/// request without going through admission therefore does not compile, which
/// is the property a test alone could not hold: the previous round of this
/// fix tested the limiter in isolation and left the wiring to reviewers'
/// eyes.
///
/// It is also the accounting token. Exactly one permit exists per occupied
/// in-flight slot, it is moved into the blocking task, handed back to the
/// swarm loop with the answer, parked under the inbound request id while the
/// answer is written, and [`SyncLimiter::release`] consumes it — so a slot
/// cannot be released twice, and a refused request (which holds no permit)
/// cannot release one at all.
#[derive(Debug)]
#[must_use = "dropping a permit without SyncLimiter::release leaks the peer's in-flight slot"]
pub struct SyncPermit {
    peer: PeerId,
    /// This answer's share of [`SyncLimiter::reserved_bytes`].
    reserved: u64,
    /// The source address the bytes are charged to; `None` for one of the
    /// operator's own peers, which has no per-source share.
    source: Option<IpAddr>,
}

/// Per-peer admission for `get-blocks`: a token bucket and an in-flight cap.
///
/// Time is a parameter, not a call to `Instant::now()` inside, so the refill
/// arithmetic is testable without sleeping.
#[derive(Debug, Default)]
pub struct SyncLimiter {
    peers: HashMap<PeerId, PeerSync>,
    /// Sum of `SyncPermit::reserved` over every live permit; bounded by
    /// [`MAX_PENDING_SYNC_RESPONSE_BYTES`].
    reserved: u64,
    /// The part of `reserved` held per unconfigured source address; entries
    /// exist only while nonzero. Their sum is bounded by
    /// [`MAX_PENDING_SYNC_UNCONFIGURED_BYTES`].
    reserved_by_source: HashMap<IpAddr, u64>,
    /// Source address → refused until; see [`SYNC_UNREAD_COOLDOWN`].
    cooling: HashMap<IpAddr, Instant>,
}

impl SyncLimiter {
    /// Admit one request, or say why not. The [`SyncPermit`] returned on `Ok`
    /// holds the peer's in-flight slot until it is handed to
    /// [`SyncLimiter::release`].
    #[cfg(test)]
    pub fn begin(&mut self, peer: PeerId, now: Instant) -> Result<SyncPermit, SyncRefusal> {
        self.begin_from(peer, None, now)
    }

    /// [`Self::begin`] for a peer reached over an inbound connection from
    /// `source` that is not one of the operator's own peers. `None` is a
    /// configured or dialled peer: it answers to the global ceiling only.
    pub fn begin_from(&mut self, peer: PeerId, source: Option<IpAddr>, now: Instant) -> Result<SyncPermit, SyncRefusal> {
        let e = self.peers.entry(peer).or_insert(PeerSync {
            tokens: SYNC_ANSWER_BURST,
            last: now,
            inflight: 0,
            disconnect_pending: false,
        });
        // Refill first: `saturating_duration_since` because a caller may hand
        // in a `now` that is not after `last` (it never does in the swarm
        // loop, but a panic here would be a remote kill switch).
        let dt = now.saturating_duration_since(e.last).as_secs_f64();
        e.last = now;
        e.tokens = (e.tokens + dt * SYNC_ANSWERS_PER_SEC).min(SYNC_ANSWER_BURST);
        // The in-flight cap is checked BEFORE a token is spent: a peer that is
        // simply being served slowly should not also lose its budget.
        if e.inflight >= MAX_INFLIGHT_SYNC_PER_PEER {
            return Err(SyncRefusal::TooManyInFlight);
        }
        // Likewise before a token is spent: the backlog is everybody's, and a
        // peer refused for it has cost this node nothing. The size of the
        // answer is not known yet, so the worst case is what must fit.
        if self.reserved.saturating_add(MAX_SYNC_FRAME) > MAX_PENDING_SYNC_RESPONSE_BYTES {
            return Err(SyncRefusal::ResponseBacklog);
        }
        // And the same for the two shares inside that ceiling.
        if let Some(source) = source {
            if self.cooling.get(&source).is_some_and(|until| now < *until) {
                return Err(SyncRefusal::SourceBacklog);
            }
            let held = self.reserved_by_source.get(&source).copied().unwrap_or(0);
            if held.saturating_add(MAX_SYNC_FRAME) > MAX_PENDING_SYNC_SOURCE_BYTES {
                return Err(SyncRefusal::SourceBacklog);
            }
            let unconfigured = self.reserved_by_source.values().fold(0u64, |sum, b| sum.saturating_add(*b));
            if unconfigured.saturating_add(MAX_SYNC_FRAME) > MAX_PENDING_SYNC_UNCONFIGURED_BYTES {
                return Err(SyncRefusal::ResponseBacklog);
            }
        }
        if e.tokens < 1.0 {
            return Err(SyncRefusal::RateLimited);
        }
        e.tokens -= 1.0;
        // Guarded by `e.inflight >= MAX_INFLIGHT_SYNC_PER_PEER` returning
        // above: `e.inflight` is a small per-peer in-flight counter, always
        // below that cap here — saturating is the intended semantics for a
        // counter regardless.
        e.inflight = e.inflight.saturating_add(1);
        self.reserved = self.reserved.saturating_add(MAX_SYNC_FRAME);
        if let Some(source) = source {
            let held = self.reserved_by_source.entry(source).or_insert(0);
            *held = held.saturating_add(MAX_SYNC_FRAME);
        }
        Ok(SyncPermit { peer, reserved: MAX_SYNC_FRAME, source })
    }

    /// Give `bytes` of a permit's reservation back to its source's share.
    fn unreserve_source(&mut self, source: Option<IpAddr>, bytes: u64) {
        let Some(source) = source else { return };
        if let Some(held) = self.reserved_by_source.get_mut(&source) {
            *held = held.saturating_sub(bytes);
            if *held == 0 {
                self.reserved_by_source.remove(&source);
            }
        }
    }

    /// The answer this permit covers was handed to libp2p and timed out
    /// without being read. Charged to the source address, not the peer id:
    /// a new id costs nothing. Call before [`Self::release`].
    pub fn note_unread(&mut self, permit: &SyncPermit, now: Instant) {
        let Some(source) = permit.source else { return };
        if !self.cooling.contains_key(&source) {
            self.cooling.retain(|_, until| now < *until);
            if self.cooling.len() >= MAX_COOLING_SYNC_SOURCES {
                return;
            }
        }
        self.cooling.insert(source, now + SYNC_UNREAD_COOLDOWN);
    }

    /// The answer is built: shrink the permit's worst-case reservation to the
    /// bytes actually waiting to be written. Never grows it — admission was
    /// decided against the worst case.
    pub fn settle(&mut self, permit: &mut SyncPermit, actual: u64) {
        let keep = actual.min(permit.reserved);
        self.reserved = self.reserved.saturating_sub(permit.reserved.saturating_sub(keep));
        self.unreserve_source(permit.source, permit.reserved.saturating_sub(keep));
        permit.reserved = keep;
    }

    /// Answer bytes currently reserved across all peers.
    pub fn reserved_bytes(&self) -> u64 {
        self.reserved
    }

    /// One answer was written (or failed): give the slot and its bytes back.
    ///
    /// Takes the permit **by value** on purpose. The first cut of this fix
    /// released by `PeerId` from the response channel, which every answer
    /// travels down — including the empty one sent to a REFUSED peer. A peer
    /// that flooded `get-blocks` therefore had a slot freed per refusal it
    /// provoked, so the in-flight cap it had just tripped stopped binding:
    /// the defence paid the attacker. Only a permit can be released now, and
    /// a refusal never gets one.
    pub fn release(&mut self, permit: SyncPermit) {
        self.reserved = self.reserved.saturating_sub(permit.reserved);
        self.unreserve_source(permit.source, permit.reserved);
        let mut remove = false;
        if let Some(e) = self.peers.get_mut(&permit.peer) {
            e.inflight = e.inflight.saturating_sub(1);
            // R3 M-7: finish a removal `forget` deferred because this was the
            // last answer still in flight for a peer that already
            // disconnected. `forget` cannot wait for this itself — it is not
            // called again — so this is the only place left to close the leak.
            remove = e.inflight == 0 && e.disconnect_pending;
        }
        if remove {
            self.peers.remove(&permit.peer);
        }
    }

    /// Peer gone. Dropping the record refunds its burst, which is why it is
    /// only done when the last connection closes — a peer cannot reset its
    /// own bucket without paying for a full reconnect.
    ///
    /// Called exactly once per peer, from `ConnectionClosed` (R3 M-7): if an
    /// answer is still being built, the entry is marked rather than dropped —
    /// dropping it here would refund the peer's budget mid-flight — and
    /// [`SyncLimiter::release`] removes it the moment the last in-flight slot
    /// clears, since no second disconnect event will ever arrive to retry.
    pub fn forget(&mut self, peer: &PeerId) {
        if let Some(e) = self.peers.get_mut(peer) {
            if e.inflight > 0 {
                e.disconnect_pending = true;
                return;
            }
        }
        self.peers.remove(peer);
    }

    /// Peers currently tracked. Bounded by the connected set because
    /// [`SyncLimiter::forget`] runs on the last disconnect.
    pub fn tracked(&self) -> usize {
        self.peers.len()
    }
}

/// How often unconnected configured peers are re-dialled.
const REDIAL_INTERVAL: Duration = Duration::from_secs(10);

// ── The validation verdict the engine hands back ────────────────────────────

/// Where a gossip message came from, opaque to the engine.
///
/// Carried on [`NetEvent::Attestation`] so the engine's decision can be routed
/// back to the exact message and peer. [`Origin::none`] is what the devnet
/// transport supplies and what locally-produced messages carry; reporting on
/// it is a no-op.
#[derive(Clone, Debug, Default)]
pub struct Origin {
    inner: Option<(MessageId, PeerId)>,
    /// The peer and advertised slot for a block awaiting the engine's
    /// admission verdict. Unlike `inner`, this is also present for directed
    /// sync responses, which have no gossipsub message id.
    block_hint: Option<(PeerId, u64)>,
    reservation: Option<Arc<crate::net::SourceReservation>>,
    /// The block answers this node's own sync request or came from a peer
    /// the operator configured. Node-local scheduling only: such a block is
    /// verified under the allowance gossip cannot spend, never trusted more.
    directed_block: bool,
    /// The block was read from a peer the operator configured (a connection
    /// this node dialled), by whatever road. Narrower than `directed_block`:
    /// an answer to this node's own sync request is directed from any peer,
    /// and says nothing about who the peer is. Node-local admission only:
    /// the one place above the per-duty proposal count belongs to such a
    /// peer; the block is never trusted more.
    configured_peer: bool,
    /// The devnet-mesh connection a block was read from (audit L1C-60;
    /// `net::next_connection_id`). Node-local scheduling only: it chooses
    /// which peer a sync rewind is asked of, and nothing else.
    mesh_connection: Option<u64>,
}

impl Origin {
    /// See the `mesh_connection` field.
    pub(crate) fn mesh_connection(&self) -> Option<u64> {
        self.mesh_connection
    }

    pub(crate) fn set_mesh_connection(&mut self, connection: u64) {
        self.mesh_connection = Some(connection);
    }

    pub(crate) fn set_reservation(&mut self, guard: Arc<crate::net::SourceReservation>) {
        self.reservation = Some(guard);
    }

    /// Opaque transport admission identity used only for node-local expensive
    /// work fairness. Devnet contributes its normalized IP; libp2p contributes
    /// its authenticated peer id through the same reservation type.
    pub(crate) fn verification_source(&self) -> Option<[u8; 32]> {
        self.reservation.as_ref().map(|guard| guard.verification_source())
    }

    /// See the `directed_block` field.
    pub(crate) fn directed_block(&self) -> bool {
        self.directed_block
    }

    pub(crate) fn mark_directed_block(&mut self) {
        self.directed_block = true;
    }

    /// See the `configured_peer` field.
    pub(crate) fn configured_peer(&self) -> bool {
        self.configured_peer
    }

    pub(crate) fn mark_configured_peer(&mut self) {
        self.configured_peer = true;
    }

    /// The engine accepted this message after verifying it. Tells the devnet
    /// mesh, which uses it to tell a peer that proved itself from one that
    /// merely connected (`net::DeliveryProof`); a no-op for every other origin.
    pub(crate) fn note_mesh_delivery_verified(&self) {
        if let Some(reservation) = &self.reservation {
            reservation.delivery_verified();
        }
    }

    /// Exact wire charge retained by the transport reservation after
    /// canonical decoding. `None` is local/source-free work, which falls back
    /// to computing its canonical size at queue admission.
    pub(crate) fn reserved_bytes(&self) -> Option<usize> {
        self.reservation.as_ref().map(|guard| guard.bytes())
    }

    /// No provenance: devnet transport, or a message this node produced.
    pub fn none() -> Self {
        Origin {
            inner: None,
            block_hint: None,
            reservation: None,
            directed_block: false,
            configured_peer: false,
            mesh_connection: None,
        }
    }

    /// A directed-sync block has peer provenance but no gossipsub message id.
    /// It is directed whoever answered; `configured` says whether the peer
    /// that answered is one the operator configured.
    fn sync_block(peer: PeerId, slot: u64, configured: bool) -> Self {
        Origin {
            inner: None,
            block_hint: Some((peer, slot)),
            reservation: None,
            directed_block: true,
            configured_peer: configured,
            mesh_connection: None,
        }
    }

    /// A gossiped block, relayed or not on the engine's verdict. From a peer
    /// the operator configured (`configured`) it is directed as well.
    fn gossip_block(message_id: MessageId, source: PeerId, slot: u64, configured: bool) -> Self {
        Origin {
            inner: Some((message_id, source)),
            block_hint: Some((source, slot)),
            reservation: None,
            directed_block: configured,
            configured_peer: configured,
            mesh_connection: None,
        }
    }
}

/// The three verbs gossipsub understands, and the only mapping
/// [`GossipDecision`](bloch_pos_committee::gossip::GossipDecision) is allowed.
///
/// The split exists so a caller *cannot* wire an `Ignore` into a peer penalty:
/// `Ignore` drops the message and says nothing about the peer, `Reject` drops
/// it and counts against the peer's P4 score. Confusing the two is how a mesh
/// graylists its honest peers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Valid: relay it and count the peer's delivery.
    Accept,
    /// Drop without relaying. No penalty — every honest race lands here.
    Ignore,
    /// Provable violation. Drop, and penalize the forwarding peer.
    Reject,
}

impl From<Verdict> for MessageAcceptance {
    fn from(v: Verdict) -> Self {
        match v {
            Verdict::Accept => MessageAcceptance::Accept,
            Verdict::Ignore => MessageAcceptance::Ignore,
            Verdict::Reject => MessageAcceptance::Reject,
        }
    }
}

// ── Directed sync wire format ───────────────────────────────────────────────
//
// Hand-rolled, fixed-order, little-endian — the same discipline `codec.rs`
// states and for the same reason: no serde, no reflection, and a decoder that
// refuses `encode(x) ‖ junk`. Block bytes inside the response are exactly
// `codec::encode_envelope` output, so a synced block and a gossiped block are
// the same object, not two encodings that can disagree.

/// A directed sync request. One variant today; the tag byte is there so a
/// second one does not need a new protocol id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncRequest {
    /// Every block with `slot > after_slot`, capped at `limit`.
    GetBlocks { after_slot: u64, limit: u32 },
}

/// The answer to a [`SyncRequest`]: encoded block envelopes, in chain order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncResponse {
    Blocks { envelopes: Vec<Vec<u8>> },
}

const SYNC_TAG_GET_BLOCKS: u8 = 0x01;
const SYNC_TAG_BLOCKS: u8 = 0x01;

pub fn encode_sync_request(req: &SyncRequest) -> Vec<u8> {
    sync_request_bytes(req).to_vec()
}

fn sync_request_bytes(req: &SyncRequest) -> [u8; 13] {
    match req {
        SyncRequest::GetBlocks { after_slot, limit } => {
            let mut out = [0u8; 13];
            out[0] = SYNC_TAG_GET_BLOCKS;
            out[1..9].copy_from_slice(&after_slot.to_le_bytes());
            out[9..13].copy_from_slice(&limit.to_le_bytes());
            out
        }
    }
}

pub fn decode_sync_request(buf: &[u8]) -> Result<SyncRequest, crate::codec::DecodeErr> {
    let mut r = crate::codec::Reader::new(buf);
    match r.u8()? {
        SYNC_TAG_GET_BLOCKS => {
            let after_slot = r.u64()?;
            let limit = r.u32()?;
            r.finish()?;
            Ok(SyncRequest::GetBlocks { after_slot, limit })
        }
        _ => Err(crate::codec::DecodeErr("unknown sync request tag")),
    }
}

pub fn encode_sync_response(resp: &SyncResponse) -> Vec<u8> {
    match resp {
        SyncResponse::Blocks { envelopes } => {
            // Capacity hint only: saturating is the intended semantics.
            let cap = envelopes
                .iter()
                .map(|e| e.len().saturating_add(4))
                .fold(5usize, |acc, n| acc.saturating_add(n));
            let mut out = Vec::with_capacity(cap);
            out.push(SYNC_TAG_BLOCKS);
            out.extend_from_slice(&(envelopes.len() as u32).to_le_bytes());
            for e in envelopes {
                crate::codec::put_bytes(&mut out, e);
            }
            out
        }
    }
}

pub fn decode_sync_response(buf: &[u8]) -> Result<SyncResponse, crate::codec::DecodeErr> {
    let mut r = crate::codec::Reader::new(buf);
    match r.u8()? {
        SYNC_TAG_BLOCKS => {
            let n = r.u32()? as usize;
            if n > MAX_SYNC_BLOCKS {
                return Err(crate::codec::DecodeErr("sync response over the block cap"));
            }
            let mut envelopes = Vec::with_capacity(n);
            for _ in 0..n {
                envelopes.push(r.bytes()?);
            }
            r.finish()?;
            Ok(SyncResponse::Blocks { envelopes })
        }
        _ => Err(crate::codec::DecodeErr("unknown sync response tag")),
    }
}

/// Delimited-by-EOF codec: request-response opens a fresh substream per
/// message and closes the write half, so a sentinel read after the declared
/// fields distinguishes the exact message from `encode(x) || junk`.
#[derive(Clone, Default)]
pub struct SyncCodec;

#[async_trait]
impl RrCodec for SyncCodec {
    type Protocol = StreamProtocol;
    type Request = SyncRequest;
    type Response = SyncResponse;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<SyncRequest>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_sync_request(io).await
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<SyncResponse>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_sync_response(io).await
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        req: SyncRequest,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_sync_request(io, &req).await
    }

    async fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        resp: SyncResponse,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_sync_response(io, resp).await
    }
}

async fn read_sync_request<T: AsyncRead + Unpin + Send>(io: &mut T) -> io::Result<SyncRequest> {
    let mut bytes = [0u8; 13];
    read_sync_exact(io, &mut bytes).await?;
    let mut sentinel = [0u8; 1];
    match io.read(&mut sentinel).await {
        Ok(0) => decode_sync_request(&bytes).map_err(bad_data),
        Ok(_) => Err(bad_data(crate::codec::DecodeErr("trailing bytes"))),
        Err(e) => Err(e),
    }
}

async fn write_sync_request<T: AsyncWrite + Unpin + Send>(
    io: &mut T,
    request: &SyncRequest,
) -> io::Result<()> {
    io.write_all(&sync_request_bytes(request)).await
}

async fn write_sync_response<T>(io: &mut T, resp: SyncResponse) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
{
    let SyncResponse::Blocks { envelopes } = resp;
    let envelope_count = sync_wire_len(envelopes.len())?;
    // Validate every fixed-width wire length before emitting the header. A
    // directly constructed impossible response must fail without leaving a
    // predictable partial response on the substream.
    for envelope in &envelopes {
        sync_wire_len(envelope.len())?;
    }
    let mut header = [0u8; 5];
    header[0] = SYNC_TAG_BLOCKS;
    header[1..].copy_from_slice(&envelope_count.to_le_bytes());
    io.write_all(&header).await?;
    for envelope in envelopes {
        let envelope_len = sync_wire_len(envelope.len())?;
        io.write_all(&envelope_len.to_le_bytes()).await?;
        io.write_all(&envelope).await?;
    }
    Ok(())
}

fn sync_wire_len(len: usize) -> io::Result<u32> {
    u32::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "sync field length exceeds u32"))
}

async fn read_sync_response<T: AsyncRead + Unpin + Send>(io: &mut T) -> io::Result<SyncResponse> {
    let mut header = [0u8; 5];
    read_sync_exact(io, &mut header).await?;
    if header[0] != SYNC_TAG_BLOCKS {
        return Err(bad_data(crate::codec::DecodeErr("unknown sync response tag")));
    }
    let count = u32::from_le_bytes(header[1..5].try_into().map_err(|_| {
        bad_data(crate::codec::DecodeErr("truncated"))
    })?) as usize;
    if count > MAX_SYNC_BLOCKS {
        return Err(bad_data(crate::codec::DecodeErr(
            "sync response over the block cap",
        )));
    }

    let mut wire_bytes = header.len() as u64;
    let mut envelopes = Vec::with_capacity(count);
    for _ in 0..count {
        let mut len4 = [0u8; 4];
        read_sync_exact(io, &mut len4).await?;
        wire_bytes = wire_bytes.checked_add(len4.len() as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "sync frame length overflow")
        })?;
        let len = u32::from_le_bytes(len4) as usize;
        if len > crate::codec::MAX_FIELD_LEN {
            return Err(bad_data(crate::codec::DecodeErr("length over cap")));
        }
        let frame_end = wire_bytes.checked_add(len as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "sync frame length overflow")
        })?;
        // Refuse a declared over-cap field before allocating or reading it.
        if frame_end > MAX_SYNC_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sync frame over byte cap",
            ));
        }
        let mut envelope = vec![0u8; len];
        read_sync_exact(io, &mut envelope).await?;
        wire_bytes = frame_end;
        envelopes.push(envelope);
    }

    // Request-response frames by EOF. Reading one sentinel after the declared
    // fields keeps `encode(x) || junk` invalid, including when `x` occupies
    // exactly MAX_SYNC_FRAME bytes.
    let mut sentinel = [0u8; 1];
    match io.read(&mut sentinel).await {
        Ok(0) => Ok(SyncResponse::Blocks { envelopes }),
        Ok(_) => Err(bad_data(crate::codec::DecodeErr("trailing bytes"))),
        Err(e) => Err(e),
    }
}

async fn read_sync_exact<T: AsyncRead + Unpin + Send>(
    io: &mut T,
    bytes: &mut [u8],
) -> io::Result<()> {
    io.read_exact(bytes).await.map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            bad_data(crate::codec::DecodeErr("truncated"))
        } else {
            e
        }
    })
}

fn bad_data(e: crate::codec::DecodeErr) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

// ── Behaviour ───────────────────────────────────────────────────────────────

#[derive(libp2p::swarm::NetworkBehaviour)]
struct G4Behaviour {
    gossipsub: gossipsub::Behaviour,
    identify: identify::Behaviour,
    sync: request_response::Behaviour<SyncCodec>,
    connection_limits: libp2p::connection_limits::Behaviour,
}

/// Yamux config for the swarm. See [`MAX_YAMUX_STREAMS`].
fn yamux_config() -> yamux::Config {
    let mut cfg = yamux::Config::default();
    cfg.set_max_num_streams(MAX_YAMUX_STREAMS);
    cfg
}

/// Per-topic score parameters, **every field written out**.
///
/// The `..Default::default()` this deliberately does not have is mesh defect
/// (b) of 2026-08-07: the default carries P3
/// (`mesh_message_deliveries_weight = -1.0`, threshold 20, activation 5 s) and
/// P3b, which a 30 s slot chain can never satisfy — every grafted peer crossed
/// `graylist_threshold` within seconds and the mesh could not hold anyone.
///
/// P3/P3b are set to `0.0` (the library's documented "disabled" value) and, as
/// importantly, are *visible here*: a reader can see they were decided, not
/// inherited. Because the literal is exhaustive, a new upstream field is a
/// compile error rather than a silently re-armed penalty.
pub fn topic_params(weight: f64, invalid_weight: f64) -> TopicScoreParams {
    TopicScoreParams {
        topic_weight: weight,

        // P1 — time in mesh. Small positive: sticking around is mildly good.
        time_in_mesh_weight: 0.1,
        time_in_mesh_quantum: Duration::from_secs(1),
        time_in_mesh_cap: 100.0,

        // P2 — first deliveries. The reward that actually distinguishes a
        // useful peer on a low-rate chain.
        first_message_deliveries_weight: 1.0,
        first_message_deliveries_decay: 0.97,
        first_message_deliveries_cap: 100.0,

        // P3 — mesh message deliveries: OFF. See the doc comment.
        mesh_message_deliveries_weight: 0.0,
        mesh_message_deliveries_decay: 0.0,
        mesh_message_deliveries_cap: 0.0,
        mesh_message_deliveries_threshold: 0.0,
        mesh_message_deliveries_window: Duration::from_secs(0),
        mesh_message_deliveries_activation: Duration::from_secs(0),

        // P3b — sticky mesh failure penalty: OFF, for the same reason. It
        // only fires on peers already carrying a P3 penalty, which cannot
        // exist now; leaving it armed would be leaving a trap for whoever
        // re-enables P3.
        mesh_failure_penalty_weight: 0.0,
        mesh_failure_penalty_decay: 0.0,

        // P4 — invalid messages. This is the penalty that should exist: it
        // fires only on a `Reject`, which `gossip.rs` reserves for provable
        // violations.
        invalid_message_deliveries_weight: invalid_weight,
        invalid_message_deliveries_decay: 0.5,
    }
}

/// Peer score parameters for the three Genesis-4 topics.
///
/// `behind_proxy` zeroes the IP-colocation weight. Behind a proxy/NAT every
/// inbound peer shares one source IP, and the colocation penalty (−50 ×
/// excess² over the threshold) crosses `graylist_threshold` at six peers — the
/// node then ignores its entire mesh. Off by default: the penalty is the right
/// answer to real sybil colocation, and an operator who knows they are proxied
/// says so.
pub fn peer_score_params(behind_proxy: bool) -> PeerScoreParams {
    let mut params = PeerScoreParams {
        app_specific_weight: 1.0,
        ip_colocation_factor_threshold: 3.0,
        ip_colocation_factor_weight: if behind_proxy { 0.0 } else { -50.0 },
        decay_interval: Duration::from_secs(60),
        decay_to_zero: 0.01,
        ..PeerScoreParams::default()
    };
    // Blocks carry the chain; a peer that lies about one is the worst kind.
    params.topics.insert(IdentTopic::new(TOPIC_BLOCKS).hash(), topic_params(0.5, -100.0));
    // Attestations are the highest-rate topic and the one `gossip.rs` judges.
    params
        .topics
        .insert(IdentTopic::new(TOPIC_ATTESTATIONS).hash(), topic_params(0.4, -100.0));
    params.topics.insert(IdentTopic::new(TOPIC_TXS).hash(), topic_params(0.3, -50.0));
    params
}

/// Score thresholds, as Genesis-3 runs them.
pub fn peer_score_thresholds() -> PeerScoreThresholds {
    PeerScoreThresholds {
        gossip_threshold: -100.0,
        publish_threshold: -200.0,
        graylist_threshold: -400.0,
        opportunistic_graft_threshold: 5.0,
        ..PeerScoreThresholds::default()
    }
}

/// Wall-clock epoch from which the gossipsub message id binds the topic.
///
/// The id used to be a hash of the payload alone. Gossipsub's duplicate cache
/// and its per-message score record are keyed by that id and are consulted
/// before the topic or the subscription is looked at, so bytes first seen on
/// one topic decided the fate of the same bytes on every other topic: a block
/// replayed on the transaction topic fails to decode there, is recorded as
/// invalid, and the honest copy on the block topic is then dropped as a
/// duplicate while its forwarder takes the invalid-message penalty.
///
/// **This is node-local policy, not consensus**, but it cannot be switched node
/// by node: ids travel between peers in IHAVE/IWANT/IDONTWANT. Two peers with
/// different id functions never recognise each other's advertisements, so the
/// receiver asks (IWANT) for everything, gets messages whose locally computed
/// id differs from the one it asked for, never resolves the promise, and
/// charges the sender a broken-promise behaviour penalty (P7, weight -10,
/// squared) for every advertised message. A handful per minute crosses
/// `gossip_threshold`; the two populations stop gossiping to each other and
/// prune each other from their meshes. Hence a wall-clock gate: every upgraded
/// node changes function at the same instant, with no restart in between.
///
/// `u64::MAX` is inert: ids are byte-identical to the payload-only ones. Set
/// it in a release only once the whole fleet runs a build that has this
/// gate. On a funded network the value is this constant and nothing else
/// (review round 2, GATE-09): it is part of the binary, so two nodes of one
/// release cannot disagree on it.
pub const GOSSIP_TOPIC_MSG_ID_ACTIVATION_EPOCH: u64 = u64::MAX;

/// Boot-time override of [`GOSSIP_TOPIC_MSG_ID_ACTIVATION_EPOCH`]: a decimal
/// epoch number. Every node of a network must carry the same value. Anything
/// that is not a decimal `u64` refuses to start the transport — a typo must
/// not silently leave one node on the other id function.
///
/// DEVELOPMENT AND QUALIFICATION BUILDS ONLY
/// ([`GOSSIP_TOPIC_MSG_ID_EPOCH_OVERRIDE_ALLOWED`]), where rehearsing the
/// switch without a rebuild is the point. Any other build refuses to start
/// the transport when the variable is set: a per-node value that peers
/// cannot see partitions the mesh, and it is not in the build identity.
pub const GOSSIP_TOPIC_MSG_ID_EPOCH_ENV: &str = "BLOCH_GOSSIP_TOPIC_MSG_ID_EPOCH";

/// Whether this build honours [`GOSSIP_TOPIC_MSG_ID_EPOCH_ENV`]: only builds
/// that already refuse funded manifests (`engine::run`) and carry their
/// features in `BLOCH_BUILD_VERSION`.
pub const GOSSIP_TOPIC_MSG_ID_EPOCH_OVERRIDE_ALLOWED: bool = cfg!(any(
    feature = "devnet-randao-recommit",
    feature = "devnet-l2-deposits",
    feature = "l2-activation-rehearsal",
));

/// Domain tag of the topic-bound message id. Fixed length, so it needs no
/// length prefix of its own.
const TOPIC_MSG_ID_TAG: &[u8] = b"bloch-g4/gossip-message-id/v2";

/// The payload-only message id every node computed before the gate.
fn legacy_message_id(data: &[u8]) -> MessageId {
    use sha3::{Digest, Sha3_256};
    let d = Sha3_256::digest(data);
    MessageId::from(&d[..16])
}

/// The topic-bound message id: SHA3-256 over the domain tag, the topic hash
/// (length-prefixed, so no topic/payload split is ambiguous) and the payload,
/// truncated like the legacy one.
fn topic_bound_message_id(topic: &gossipsub::TopicHash, data: &[u8]) -> MessageId {
    use sha3::{Digest, Sha3_256};
    let topic = topic.as_str().as_bytes();
    let mut h = Sha3_256::new();
    h.update(TOPIC_MSG_ID_TAG);
    h.update((topic.len() as u64).to_le_bytes());
    h.update(topic);
    h.update(data);
    let d = h.finalize();
    MessageId::from(&d[..16])
}

/// When the message id changes function, as a wall-clock instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageIdSchedule {
    /// Unix milliseconds of the first slot of the activation epoch; `None`
    /// while the gate is inert (or the instant is not representable).
    topic_bound_from_ms: Option<u64>,
}

impl MessageIdSchedule {
    /// Payload-only ids forever: today's behaviour.
    pub const INERT: Self = Self { topic_bound_from_ms: None };

    /// The schedule of a network with this genesis and cadence.
    pub fn new(genesis_time_ms: u64, slot_ms: u64, activation_epoch: u64) -> Self {
        if activation_epoch == u64::MAX {
            return Self::INERT;
        }
        let topic_bound_from_ms = activation_epoch
            .checked_mul(bloch_pos_committee::SLOTS_PER_EPOCH)
            .and_then(|slots| slots.checked_mul(slot_ms))
            .and_then(|offset| genesis_time_ms.checked_add(offset));
        Self { topic_bound_from_ms }
    }

    fn topic_bound_at(&self, now_ms: u64) -> bool {
        self.topic_bound_from_ms.is_some_and(|from| now_ms >= from)
    }

    /// The id of `m` for a node whose clock reads `now_ms`.
    fn message_id_at(&self, now_ms: u64, m: &gossipsub::Message) -> MessageId {
        if self.topic_bound_at(now_ms) {
            topic_bound_message_id(&m.topic, &m.data)
        } else {
            legacy_message_id(&m.data)
        }
    }

    fn message_id(&self, m: &gossipsub::Message) -> MessageId {
        // The inert schedule never reads the clock.
        let now_ms = match self.topic_bound_from_ms {
            None => 0,
            Some(_) => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64),
        };
        self.message_id_at(now_ms, m)
    }
}

/// The activation epoch this boot uses: the override if one is set, else the
/// built-in constant.
fn topic_msg_id_activation_epoch(raw: Option<&std::ffi::OsStr>) -> Result<u64, String> {
    topic_msg_id_activation_epoch_for(raw, GOSSIP_TOPIC_MSG_ID_EPOCH_OVERRIDE_ALLOWED)
}

fn topic_msg_id_activation_epoch_for(
    raw: Option<&std::ffi::OsStr>,
    override_allowed: bool,
) -> Result<u64, String> {
    match raw {
        None => Ok(GOSSIP_TOPIC_MSG_ID_ACTIVATION_EPOCH),
        Some(raw) if !override_allowed => Err(format!(
            "{GOSSIP_TOPIC_MSG_ID_EPOCH_ENV}={raw:?} is set, but only development and qualification builds \
             honour it. In this build the gossip message-id epoch is compiled in; unset the variable"
        )),
        Some(raw) => raw
            .to_str()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| {
                format!("{GOSSIP_TOPIC_MSG_ID_EPOCH_ENV}={raw:?} is not a decimal epoch number")
            }),
    }
}

/// The gossipsub config.
///
/// `validate_messages()` is the switch that makes `gossip.rs` load-bearing:
/// with it on, gossipsub relays nothing until the node reports a verdict, so
/// this node never forwards an attestation it has not judged.
pub fn gossipsub_config(schedule: MessageIdSchedule) -> Result<gossipsub::Config, String> {
    // Message id = truncated SHA3-256, of the payload alone until `schedule`
    // activates and of tag ‖ topic ‖ payload after (see
    // [`GOSSIP_TOPIC_MSG_ID_ACTIVATION_EPOCH`]). Deterministic across
    // toolchains (the default hasher is not — two nodes on different Rust
    // versions computed different ids and broke dedup), and sha3 is already
    // this tree's only hash.
    let msg_id_fn = move |m: &gossipsub::Message| schedule.message_id(m);
    gossipsub::ConfigBuilder::default()
        .protocol_id_prefix(GOSSIP_PROTOCOL_PREFIX)
        .heartbeat_interval(Duration::from_secs(1))
        .validation_mode(ValidationMode::Strict)
        .validate_messages()
        .message_id_fn(msg_id_fn)
        .max_transmit_size(MAX_GOSSIP_BYTES)
        .duplicate_cache_time(DUPLICATE_CACHE_TIME)
        .build()
        .map_err(|e| format!("gossipsub config: {e}"))
}

// ── Handle ──────────────────────────────────────────────────────────────────

enum Command {
    /// A typed frame from the engine (`net::FRAME_*` byte, then payload),
    /// routed to a topic or to the directed-sync path by that byte.
    Broadcast(Vec<u8>),
    /// A local block whose bytes and suppression id were derived together.
    BroadcastBlock(crate::net::PreparedBlockBroadcast),
    /// One admitted transaction whose canonical payload is already owned.
    BroadcastTransaction(crate::net::PreparedTransactionBroadcast),
    /// The engine's verdict on a gossip message it was handed.
    Report(Origin, Verdict),
}

/// The engine's view of the libp2p stack: publish frames, report verdicts.
pub struct Handle {
    cmd: tokio::sync::mpsc::UnboundedSender<Command>,
    /// This node's libp2p identity. Public information; printed at boot so an
    /// operator can build the `/p2p/<id>` multiaddr peers dial.
    pub peer_id: PeerId,
    /// Peers connected right now, written by the swarm loop. Shared rather
    /// than asked for, because the RPC thread must not block on the swarm's
    /// command channel to answer a status question.
    peers_live: Arc<AtomicUsize>,
    /// One confirmed bound address per requested listener. In particular, a
    /// caller that requested `/tcp/0` gets the kernel-selected port here.
    listen_addrs: Vec<Multiaddr>,
}

impl Handle {
    /// Publish one engine frame. Routing is by the leading `net::FRAME_*`
    /// byte, so the engine's call sites are identical on both transports.
    pub fn broadcast(&self, frame: Vec<u8>) {
        let _ = self.cmd.send(Command::Broadcast(frame));
    }

    pub(crate) fn broadcast_block(&self, prepared: crate::net::PreparedBlockBroadcast) {
        let _ = self.cmd.send(Command::BroadcastBlock(prepared));
    }

    pub(crate) fn broadcast_transaction(
        &self,
        prepared: crate::net::PreparedTransactionBroadcast,
    ) {
        let _ = self.cmd.send(Command::BroadcastTransaction(prepared));
    }

    /// Peers with a live connection right now. `0` on a swarm that is bound
    /// and that nobody has reached — the state a node on the wrong transport
    /// sits in while its log says `applied` and `finalized`.
    pub fn peer_count(&self) -> usize {
        self.peers_live.load(Ordering::Acquire)
    }

    /// One address per listener, confirmed by libp2p's `NewListenAddr` event
    /// before [`start`] returned.
    pub fn listen_addrs(&self) -> &[Multiaddr] {
        &self.listen_addrs
    }

    /// Report the engine's decision on a gossip message. A no-op for an
    /// [`Origin::none`].
    pub fn report(&self, origin: &Origin, verdict: Verdict) {
        if origin.inner.is_some() || origin.block_hint.is_some() {
            let _ = self.cmd.send(Command::Report(origin.clone(), verdict));
        }
    }
}

/// What `start` needs to bring a node onto the network.
pub struct Config {
    /// Addresses to listen on. `/ip4/0.0.0.0/tcp/16400` is the usual one.
    pub listen: Vec<Multiaddr>,
    /// Peers to dial and keep dialling.
    pub peers: Vec<Multiaddr>,
    /// Where `p2p_identity.bin` lives and where the block log is read from
    /// when serving a sync request.
    pub data_dir: PathBuf,
    /// Connection ceiling, enforced at the transport by `connection_limits`.
    pub max_peers: usize,
    /// Zero the IP-colocation penalty (see [`peer_score_params`]).
    pub behind_proxy: bool,
    /// The manifest's genesis time and slot cadence. Only used to turn
    /// [`GOSSIP_TOPIC_MSG_ID_ACTIVATION_EPOCH`] into a wall-clock instant.
    pub genesis_time_ms: u64,
    pub slot_ms: u64,
}

/// Load, or create, this node's libp2p transport identity.
///
/// **This is a transport identity, not a validator key and not a spending
/// key.** It authenticates a socket; it signs no block, no attestation and no
/// value. Validator keys are produced by `keygen` for devnet and by the
/// air-gapped ceremony of BLOCH-GENESIS-KEYS.md for anything real — never
/// here, never as a side effect of starting a node.
fn load_or_create_identity(path: &std::path::Path) -> io::Result<identity::Keypair> {
    match std::fs::read(path) {
        Ok(bytes) => identity::Keypair::from_protobuf_encoding(&bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("p2p identity: {e}"))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let kp = identity::Keypair::generate_ed25519();
            let bytes = kp
                .to_protobuf_encoding()
                .map_err(|e| io::Error::other(format!("p2p identity: {e}")))?;
            crate::store::atomic_private_write(path, &bytes)?;
            Ok(kp)
        }
        Err(e) => Err(e),
    }
}

/// Start the libp2p stack on its own thread and return the engine's handle.
///
/// The swarm runs on a current-thread tokio runtime in a dedicated OS thread;
/// the engine stays synchronous and keeps receiving [`NetEvent`]s on the same
/// `std::sync::mpsc` channel the devnet transport feeds. Nothing about the
/// engine's shape changes with the transport.
pub fn start(
    cfg: Config,
    events: EngineSender<NetEvent>,
    head_slot: Arc<AtomicU64>,
    budget: Arc<crate::net::QueueBudget>,
) -> io::Result<Handle> {
    std::fs::create_dir_all(&cfg.data_dir)?;
    let keypair = load_or_create_identity(&cfg.data_dir.join("p2p_identity.bin"))?;
    let peer_id = PeerId::from(keypair.public());

    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
    let (ready_tx, ready_rx) =
        std::sync::mpsc::channel::<io::Result<Vec<Multiaddr>>>();
    let peers_live = Arc::new(AtomicUsize::new(0));
    let peers_live_swarm = peers_live.clone();

    std::thread::Builder::new().name("bloch-p2p".into()).spawn(move || {
        // GATE-08: a panic in the swarm (libp2p internals, an overflow check)
        // must end the process, not leave a validator running with no network.
        let _essential = crate::EssentialThread::new("bloch-p2p");
        let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(rt) => rt,
            Err(e) => {
                let _ = ready_tx.send(Err(e));
                return;
            }
        };
        rt.block_on(async move {
            match build_swarm(&keypair, &cfg) {
                Ok((swarm, listeners)) => {
                    run_swarm(
                        swarm,
                        cfg,
                        cmd_rx,
                        events,
                        head_slot,
                        peers_live_swarm,
                        budget,
                        ready_tx,
                        listeners,
                    )
                    .await;
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                }
            }
        });
    })?;

    match ready_rx.recv() {
        Ok(Ok(listen_addrs)) => Ok(Handle { cmd: cmd_tx, peer_id, peers_live, listen_addrs }),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::other("p2p thread died before it started")),
    }
}

type Swarm = libp2p::Swarm<G4Behaviour>;

type ListenerId = libp2p::core::transport::ListenerId;

fn build_swarm(
    keypair: &identity::Keypair,
    cfg: &Config,
) -> io::Result<(Swarm, Vec<ListenerId>)> {
    let msg_id_epoch =
        topic_msg_id_activation_epoch(std::env::var_os(GOSSIP_TOPIC_MSG_ID_EPOCH_ENV).as_deref())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if msg_id_epoch != u64::MAX {
        println!("p2p: topic-bound gossip message ids from epoch {msg_id_epoch}");
    }
    let schedule = MessageIdSchedule::new(cfg.genesis_time_ms, cfg.slot_ms, msg_id_epoch);
    let gs_cfg = gossipsub_config(schedule).map_err(io::Error::other)?;
    let mut gs = gossipsub::Behaviour::new(MessageAuthenticity::Signed(keypair.clone()), gs_cfg)
        .map_err(|e| io::Error::other(format!("gossipsub: {e}")))?;
    if let Err(e) = gs.with_peer_score(peer_score_params(cfg.behind_proxy), peer_score_thresholds()) {
        return Err(io::Error::other(format!("peer scoring configuration failed: {e}")));
    }

    let max_peers = cfg.max_peers as u32;
    let mut swarm = SwarmBuilder::with_existing_identity(keypair.clone())
        .with_tokio()
        .with_tcp(libp2p::tcp::Config::default(), noise::Config::new, yamux_config)
        .map_err(|e| io::Error::other(e.to_string()))?
        .with_dns()
        .map_err(|e| io::Error::other(e.to_string()))?
        .with_behaviour(|key| {
            let identify = identify::Behaviour::new(identify::Config::new(
                IDENTIFY_PROTOCOL.into(),
                key.public(),
            ));
            // Hold established-incoming at max_peers so inbound dials cannot
            // fill every slot (eclipse hardening — bounded, not adversarially
            // tested); allow 2× total for churn headroom.
            let limits = libp2p::connection_limits::ConnectionLimits::default()
                .with_max_established(Some(max_peers.saturating_mul(2)))
                .with_max_established_incoming(Some(max_peers))
                .with_max_established_per_peer(Some(MAX_CONNECTIONS_PER_PEER))
                .with_max_pending_incoming(Some(max_peers))
                .with_max_pending_outgoing(Some(max_peers.max(1)));
            G4Behaviour {
                gossipsub: gs,
                identify,
                sync: request_response::Behaviour::with_codec(
                    SyncCodec,
                    std::iter::once((SYNC_PROTOCOL, ProtocolSupport::Full)),
                    RrConfig::default()
                        .with_request_timeout(Duration::from_secs(30))
                        .with_max_concurrent_streams(MAX_CONCURRENT_SYNC_STREAMS),
                ),
                connection_limits: libp2p::connection_limits::Behaviour::new(limits),
            }
        })
        .map_err(|e| io::Error::other(e.to_string()))?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(300)))
        .build();

    for t in [TOPIC_BLOCKS, TOPIC_ATTESTATIONS, TOPIC_TXS] {
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&IdentTopic::new(t))
            .map_err(|e| io::Error::other(format!("subscribe {t}: {e}")))?;
    }
    let mut listeners = Vec::with_capacity(cfg.listen.len());
    for addr in &cfg.listen {
        listeners.push(
            swarm
                .listen_on(addr.clone())
                .map_err(|e| io::Error::other(e.to_string()))?,
        );
    }
    Ok((swarm, listeners))
}

/// State the swarm loop owns.
struct Loop {
    outgoing_sync: sync_requests::Requests,
    budget: Arc<crate::net::QueueBudget>,
    events: EngineSender<NetEvent>,
    data_dir: PathBuf,
    head_slot: Arc<AtomicU64>,
    /// Height hints from blocks the engine admitted. An admitted block is not
    /// proof of canonical progress, so one sync slot still ignores these
    /// claims and rotates across the connected set.
    peer_head: HashMap<PeerId, u64>,
    sync_rotation: usize,
    /// Blocks published or received within [`REGOSSIP_SUPPRESS_TTL`]. Pruned
    /// on insert, so it stays bounded by the TTL and not by uptime.
    recent_blocks: HashMap<[u8; 32], Instant>,
    /// Conservative lower bound on the oldest retained timestamp. Refreshing
    /// an ID may leave this stale and early, causing one harmless extra scan;
    /// insertion and a completed scan ensure it is never later than reality.
    recent_blocks_expiry_hint: Option<Instant>,
    /// Full sync pages chased since the engine's applied head last moved,
    /// PER PEER (R1 A3-M3 — see [`MAX_PAGES_WITHOUT_PROGRESS`]). Evicted on
    /// disconnect by [`Loop::forget_peer`], so identity churn cannot grow
    /// this past the connected-peer count.
    chase: HashMap<PeerId, PeerChase>,
    /// Address → the peer id reachable there, learned from a successful dial
    /// and from identify's advertised listen addresses. Lets an address-only
    /// `--p2p-peer` be recognised as already connected on the redial tick.
    ///
    /// The identify half matters more than it looks: when a pair of nodes both
    /// list each other, one side's connection is *inbound*, so it never dials
    /// and never learns the mapping from a dial. Without identify it redials
    /// that peer forever — and libp2p's TCP port reuse makes each of those
    /// dials fail with EADDRINUSE against the connection that already exists,
    /// which reads in the log exactly like a peer that cannot be reached.
    ///
    /// Bounded (R1 A3-M5): see [`MAX_DIALED_ADDRS`]. `dialed_order` is the
    /// FIFO eviction queue — same shape as `Engine::orphans` in `engine.rs`,
    /// deliberately: oldest-inserted-address-out, not an access-order LRU,
    /// because the property that matters is "this map cannot outgrow a bound
    /// regardless of what a peer advertises", not recency.
    dialed: HashMap<Multiaddr, PeerId>,
    dialed_order: VecDeque<Multiaddr>,
    /// Per-peer admission for the `get-blocks` requests this node ANSWERS.
    /// See [`SyncLimiter`].
    sync_limiter: SyncLimiter,
    /// Permits of answers handed to libp2p and not yet reported sent or
    /// failed, by inbound request id. See [`deliver_sync_answer`].
    sync_awaiting_write: HashMap<request_response::InboundRequestId, SyncPermit>,
    topics: Topics,
    /// Distinct peers with at least one connection up right now, shared with
    /// [`Handle::peer_count`] so the RPC can read it without touching the
    /// swarm. Maintained on `ConnectionEstablished`/`ConnectionClosed` at the
    /// `num_established` boundaries, so a peer holding the usual two
    /// connections (both sides dialled) counts once.
    peers_live: Arc<AtomicUsize>,
    /// Per-source share of inbound connections. See [`InboundSources`].
    inbound_sources: InboundSources,
    /// The addresses this node dials because the operator configured them.
    /// See [`ConfiguredAddrs`].
    configured: ConfiguredAddrs,
}

/// Connections one peer id may hold, both directions together, enforced by
/// `connection_limits`. An honest pair holds two when both sides dial; four
/// leaves room for a simultaneous-dial race and for a reconnect that overlaps
/// the connection it replaces. Without it one identity could take every
/// inbound slot by itself.
const MAX_CONNECTIONS_PER_PEER: u32 = 4;

/// Share of the inbound connection ceiling (`max_peers`) one source may hold:
/// an IPv4 address or an IPv6 /64, see [`crate::connection_limit::limit_key`].
///
/// One eighth, so 8 at the default `--max-peers 64`, and never below 2 so a
/// peer can still replace its own connection on a small node. Peer ids are
/// free to mint, so the per-peer limit alone leaves one host able to hold
/// every inbound slot under as many identities as it likes; this binds the
/// host. Gossipsub already graylists the sixth peer on one address (see
/// [`peer_score_params`]), so an honest deployment does not come near it.
fn inbound_share_per_source(max_peers: usize) -> usize {
    (max_peers / 8).max(2)
}

/// Per-source accounting of established inbound connections.
///
/// `connection_limits` in this libp2p release counts per peer and in total
/// but not per address, so the share is checked when a connection is
/// established and a connection past it is closed at once.
struct InboundSources {
    /// `None` behind a proxy, where every inbound peer has the proxy's
    /// address and a per-source share would refuse the whole network.
    share: Option<usize>,
    /// The operator's own `--p2p-peer` entries, by address and by peer id
    /// where the entry carries one. These are never refused and never count
    /// against a share.
    configured_sources: HashSet<IpAddr>,
    configured_peers: HashSet<PeerId>,
    by_connection: HashMap<ConnectionId, IpAddr>,
    held: HashMap<IpAddr, usize>,
}

/// The operator's `--p2p-peer` entries as this node dials them: each address
/// without its `/p2p/<id>` part, and the peer id when the entry names one.
///
/// A dialled connection is recorded as a configured peer's
/// ([`Loop::note_dialed`], [`Loop::is_configured_peer`]) only when it is a
/// dial to one of these. This node's own dials are all to configured
/// addresses, but the swarm also dials on a behaviour's behalf: a sync
/// request to a peer whose connection has just closed is dialled at the
/// addresses that peer advertised through identify. A peer reached that way
/// chose the address itself; it is not one the operator configured.
#[derive(Default)]
struct ConfiguredAddrs(Vec<(Multiaddr, Option<PeerId>)>);

impl ConfiguredAddrs {
    fn new<'a>(configured: impl Iterator<Item = &'a Multiaddr>) -> Self {
        Self(configured.map(|addr| (without_peer_id(addr), peer_id_of(addr))).collect())
    }

    /// Whether a connection this node dialled to `address`, which reached
    /// `peer`, is a dial to a configured peer: `peer` is one an entry
    /// names, or `address` is that of an entry that names no peer id (the
    /// operator then configured whoever answers there). The swarm appends
    /// `/p2p/<id>` to an address when it knows the id, so addresses are
    /// compared without that part.
    fn names(&self, address: &Multiaddr, peer: &PeerId) -> bool {
        let dialled = without_peer_id(address);
        self.0.iter().any(|(configured, id)| match id {
            Some(id) => id == peer,
            None => *configured == dialled,
        })
    }
}

/// `addr` without its `/p2p/<id>` parts.
fn without_peer_id(addr: &Multiaddr) -> Multiaddr {
    addr.iter().filter(|part| !matches!(part, libp2p::multiaddr::Protocol::P2p(_))).collect()
}

/// The source a remote multiaddr is charged to, if it names an IP address.
fn source_of(addr: &Multiaddr) -> Option<IpAddr> {
    addr.iter().find_map(|p| match p {
        libp2p::multiaddr::Protocol::Ip4(ip) => Some(IpAddr::V4(ip)),
        libp2p::multiaddr::Protocol::Ip6(ip) => Some(IpAddr::V6(ip)),
        _ => None,
    })
    .map(crate::connection_limit::limit_key)
}

impl InboundSources {
    fn new<'a>(configured: impl Iterator<Item = &'a Multiaddr>, max_peers: usize, behind_proxy: bool) -> Self {
        let mut sources = InboundSources {
            share: (!behind_proxy).then(|| inbound_share_per_source(max_peers)),
            configured_sources: HashSet::new(),
            configured_peers: HashSet::new(),
            by_connection: HashMap::new(),
            held: HashMap::new(),
        };
        for addr in configured {
            sources.configured_sources.extend(source_of(addr));
            sources.configured_peers.extend(peer_id_of(addr));
        }
        sources
    }

    /// Record one established inbound connection. False means the source is
    /// at its share and the caller must close the connection; nothing is
    /// recorded for it. `dialed` is true when this node reached the same peer
    /// id by dialling a configured address.
    fn admit(&mut self, connection: ConnectionId, peer: &PeerId, remote: &Multiaddr, dialed: bool) -> bool {
        let Some(share) = self.share else { return true };
        let Some(source) = source_of(remote) else { return true };
        if dialed || self.configured_peers.contains(peer) || self.configured_sources.contains(&source) {
            return true;
        }
        let held = self.held.get(&source).copied().unwrap_or(0);
        if held >= share {
            return false;
        }
        self.held.insert(source, held.saturating_add(1));
        self.by_connection.insert(connection, source);
        true
    }

    /// The source an inbound connection is charged to. `None` for a
    /// connection this node dialled, one from a configured peer or source,
    /// and every connection behind a proxy: those have no per-source share.
    fn charged_source(&self, connection: &ConnectionId) -> Option<IpAddr> {
        self.by_connection.get(connection).copied()
    }

    fn release(&mut self, connection: &ConnectionId) {
        let Some(source) = self.by_connection.remove(connection) else { return };
        if let Some(held) = self.held.get_mut(&source) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                self.held.remove(&source);
            }
        }
    }
}

/// Per-peer sync-chase budget (R1 A3-M3). See [`MAX_PAGES_WITHOUT_PROGRESS`].
#[derive(Default)]
struct PeerChase {
    pages_since_progress: u32,
    head_at_last_page: u64,
}

struct Topics {
    blocks: IdentTopic,
    attestations: IdentTopic,
    txs: IdentTopic,
}

impl Loop {
    /// Update the height preference only after the engine has admitted the
    /// block. Decoding an envelope is deliberately insufficient: otherwise a
    /// peer can steer two sync fanout slots with an arbitrary header slot.
    fn note_block_verdict(&mut self, peer: PeerId, slot: u64, verdict: Verdict) {
        if verdict != Verdict::Accept {
            return;
        }
        let e = self.peer_head.entry(peer).or_insert(0);
        *e = (*e).max(slot);
    }

    fn note_block(&mut self, id: [u8; 32]) -> bool {
        self.note_block_at(id, Instant::now())
    }

    /// Record one block at an explicit instant so expiry behavior is
    /// deterministic under test. Production supplies only `Instant::now()`.
    fn note_block_at(&mut self, id: [u8; 32], now: Instant) -> bool {
        if self
            .recent_blocks_expiry_hint
            .is_some_and(|oldest| {
                now.saturating_duration_since(oldest) >= REGOSSIP_SUPPRESS_TTL
            })
        {
            #[cfg(test)]
            RECENT_BLOCK_EXPIRY_SCANS.with(|scans| scans.set(scans.get().saturating_add(1)));

            let mut next_oldest: Option<Instant> = None;
            self.recent_blocks.retain(|_, timestamp| {
                let keep = now.saturating_duration_since(*timestamp) < REGOSSIP_SUPPRESS_TTL;
                if keep {
                    next_oldest = Some(
                        next_oldest.map_or(*timestamp, |oldest| oldest.min(*timestamp)),
                    );
                }
                keep
            });
            self.recent_blocks_expiry_hint = next_oldest;
        }

        let at_capacity = self.recent_blocks.len() >= RECENT_BLOCKS_MAX;
        let fresh = match self.recent_blocks.entry(id) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                entry.insert(now);
                false
            }
            std::collections::hash_map::Entry::Vacant(_) if at_capacity => {
                // Suppression is an optimization, not an admission verdict.
                // Drop-new preserves retained work and lets the unchanged
                // publish path decide how to handle this unremembered ID.
                return true;
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(now);
                true
            }
        };
        self.recent_blocks_expiry_hint = Some(
            self.recent_blocks_expiry_hint
                .map_or(now, |oldest| oldest.min(now)),
        );
        fresh
    }

    fn emit(&self, mut ev: NetEvent, peer: PeerId) -> Option<bool> {
        // Gossip reserves from its bounded frame length before decoding. Sync
        // responses arrive already decoded, so they reserve here instead.
        if !has_source_reservation(&ev)
            && !self.budget.admit_peer(&mut ev, peer.to_bytes())
        {
            return None;
        }
        Some(self.events.send(ev).is_ok())
    }

    /// May this node chase another full page FROM `peer`? Advancing the
    /// applied head is what buys the next 64 — see
    /// [`MAX_PAGES_WITHOUT_PROGRESS`].
    ///
    /// PER PEER (R1 A3-M3): the counters used to be one shared pair, so a
    /// single peer answering full pages that never advance the applied head
    /// (every one of them on a branch this node's transition refuses) spent
    /// the entire budget, and the very next honest peer's genuine page found
    /// nothing left to chase with. Keying by `peer` means one stalling peer
    /// can only ever exhaust its OWN budget.
    fn may_chase_page(&mut self, peer: PeerId) -> bool {
        let head = self.head_slot.load(Ordering::Relaxed);
        let e = self.chase.entry(peer).or_default();
        if head > e.head_at_last_page {
            e.head_at_last_page = head;
            e.pages_since_progress = 0;
        }
        if e.pages_since_progress >= MAX_PAGES_WITHOUT_PROGRESS {
            return false;
        }
        // Guarded by `>= MAX_PAGES_WITHOUT_PROGRESS` returning `false` above:
        // a small counter, always below that cap here.
        e.pages_since_progress = e.pages_since_progress.saturating_add(1);
        true
    }

    /// Remember `addr` as reachable at `peer`, bounded to
    /// [`MAX_DIALED_ADDRS`] total distinct addresses (R1 A3-M5). A repeat
    /// address is not re-queued — its position in `dialed_order` is already
    /// spent, and re-queuing it would let a peer that keeps re-advertising
    /// the SAME address buy itself a permanent place at the front of the FIFO
    /// forever, which defeats the bound.
    fn note_dialed(&mut self, addr: Multiaddr, peer: PeerId) {
        if self.dialed.insert(addr.clone(), peer).is_none() {
            self.dialed_order.push_back(addr);
            while self.dialed_order.len() > MAX_DIALED_ADDRS {
                if let Some(oldest) = self.dialed_order.pop_front() {
                    self.dialed.remove(&oldest);
                }
            }
        }
    }

    /// Whether `peer` is one this node reached by dialling an address the
    /// operator configured. Only such a dial is recorded (see
    /// [`ConfiguredAddrs`]), so the record is how a configured peer is
    /// recognised; the entry goes when the peer's last connection closes
    /// ([`Self::forget_peer`]).
    fn is_configured_peer(&self, peer: &PeerId) -> bool {
        self.dialed.values().any(|dialed| dialed == peer)
    }

    /// A peer's last connection just closed: drop everything keyed by its
    /// identity so churn cannot grow any of these past the connected-peer
    /// count (R1 A3-M3, R1 A3-M5, R3 M-7's counterpart for the pull side).
    ///
    /// One method rather than four inline calls at the `ConnectionClosed`
    /// site so this is directly unit-testable without synthesising a
    /// `SwarmEvent`, and so a future new per-peer map has exactly one place
    /// to be wired into disconnect cleanup.
    fn forget_peer(&mut self, peer: &PeerId) {
        self.outgoing_sync.forget(peer);
        self.peer_head.remove(peer);
        self.chase.remove(peer);
        self.sync_limiter.forget(peer);
        self.dialed.retain(|_, p| p != peer);
        let dialed = &self.dialed;
        self.dialed_order.retain(|a| dialed.contains_key(a));
    }
}

async fn run_swarm(
    mut swarm: Swarm,
    cfg: Config,
    mut cmd_rx: tokio::sync::mpsc::UnboundedReceiver<Command>,
    events: EngineSender<NetEvent>,
    head_slot: Arc<AtomicU64>,
    peers_live: Arc<AtomicUsize>,
    budget: Arc<crate::net::QueueBudget>,
    ready_tx: std::sync::mpsc::Sender<io::Result<Vec<Multiaddr>>>,
    listeners: Vec<ListenerId>,
) {
    let mut st = Loop {
        outgoing_sync: sync_requests::Requests::default(),
        budget,
        events,
        data_dir: cfg.data_dir.clone(),
        head_slot,
        peer_head: HashMap::new(),
        sync_rotation: 0,
        recent_blocks: HashMap::new(),
        recent_blocks_expiry_hint: None,
        chase: HashMap::new(),
        dialed: HashMap::new(),
        dialed_order: VecDeque::new(),
        sync_limiter: SyncLimiter::default(),
        sync_awaiting_write: HashMap::new(),
        topics: Topics {
            blocks: IdentTopic::new(TOPIC_BLOCKS),
            attestations: IdentTopic::new(TOPIC_ATTESTATIONS),
            txs: IdentTopic::new(TOPIC_TXS),
        },
        peers_live,
        inbound_sources: InboundSources::new(
            cfg.peers.iter().filter(|a| !cfg.listen.contains(a)),
            cfg.max_peers,
            cfg.behind_proxy,
        ),
        configured: ConfiguredAddrs::new(cfg.peers.iter().filter(|a| !cfg.listen.contains(a))),
    };

    // `listen_on` only queues a bind. Keep processing every swarm event while
    // waiting for the corresponding NewListenAddr events so a connection on
    // an already-bound listener cannot disappear from peer bookkeeping while
    // a second listener is still coming up.
    let mut ready = Some((
        ready_tx,
        listeners,
        vec![None; cfg.listen.len()],
    ));
    if cfg.listen.is_empty() {
        let Some((tx, _, _)) = ready.take() else { return };
        let _ = tx.send(Ok(Vec::new()));
    }
    let ready_timeout = tokio::time::sleep(Duration::from_secs(30));
    tokio::pin!(ready_timeout);

    // A node's own listen address commonly appears in a peer list that was
    // written once and handed to every node in a fleet. Dialling yourself is
    // never useful and produces a permanent stream of dial errors, so drop it
    // here rather than making every operator maintain N different lists.
    let peers: Vec<Multiaddr> =
        cfg.peers.iter().filter(|a| !cfg.listen.contains(a)).cloned().collect();
    for addr in &peers {
        if let Err(e) = swarm.dial(addr.clone()) {
            eprintln!("p2p: dial {addr}: {e}");
        }
    }

    // Sync responses are read off disk on a blocking pool, then handed back
    // here to be written to the substream — the swarm loop must never sit in
    // a file read while blocks and attestations wait behind it.
    let (resp_tx, mut resp_rx) = tokio::sync::mpsc::unbounded_channel::<(
        Option<(request_response::InboundRequestId, SyncPermit)>,
        request_response::ResponseChannel<SyncResponse>,
        SyncResponse,
    )>();

    let mut redial = tokio::time::interval(REDIAL_INTERVAL);
    redial.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            ev = swarm.select_next_some() => {
                let mut startup_error = None;
                let mut startup_complete = false;
                if let Some((_, listener_ids, addresses)) = ready.as_mut() {
                    match &ev {
                        SwarmEvent::NewListenAddr { listener_id, address } => {
                            if let Some(at) = listener_ids.iter().position(|id| id == listener_id) {
                                if addresses[at].is_none() {
                                    addresses[at] = Some(address.clone());
                                    startup_complete = addresses.iter().all(Option::is_some);
                                }
                            }
                        }
                        SwarmEvent::ListenerError { listener_id, error }
                            if listener_ids.contains(listener_id) =>
                        {
                            // Non-fatal by libp2p's contract. ListenerClosed
                            // or the bounded timeout below decides startup.
                            eprintln!("p2p: listener error before ready ({listener_id:?}): {error}");
                        }
                        SwarmEvent::ListenerClosed { listener_id, reason, .. }
                            if listener_ids.contains(listener_id) =>
                        {
                            startup_error = Some(match reason {
                                Ok(()) => format!("p2p listener {listener_id:?} closed before binding"),
                                Err(e) => format!("p2p listener {listener_id:?} failed to bind: {e}"),
                            });
                        }
                        _ => {}
                    }
                }
                if startup_complete {
                    let Some((tx, _, addresses)) = ready.take() else { return };
                    let _ = tx.send(Ok(addresses.into_iter().flatten().collect()));
                } else if let Some(error) = startup_error {
                    let Some((tx, _, _)) = ready.take() else { return };
                    let _ = tx.send(Err(io::Error::other(error)));
                    return;
                }
                if !handle_swarm_event(&mut swarm, &mut st, &resp_tx, ev) {
                    return; // engine gone
                }
            }
            _ = &mut ready_timeout, if ready.is_some() => {
                let Some((tx, _, _)) = ready.take() else { return };
                let _ = tx.send(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "p2p listener did not bind within 30s",
                )));
                return;
            }
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(c) => handle_command(&mut swarm, &mut st, c),
                    None => return, // engine dropped the handle
                }
            }
            Some((permit, channel, resp)) = resp_rx.recv() => {
                deliver_sync_answer(&mut swarm, &mut st, permit, channel, resp);
            }
            _ = redial.tick() => {
                let connected: Vec<PeerId> = swarm.connected_peers().copied().collect();
                for addr in &peers {
                    // A configured peer may be written with or without its
                    // `/p2p/<id>` suffix — an operator pasting a listen address
                    // has no reason to know the id yet. When it is absent the
                    // id learned from the last successful dial of that exact
                    // address stands in, so an already-connected peer is not
                    // dialled again every tick (which would pile up a second
                    // connection per interval for the whole session).
                    let id = peer_id_of(addr).or_else(|| st.dialed.get(addr).copied());
                    if !id.is_some_and(|p| connected.contains(&p)) {
                        let _ = swarm.dial(addr.clone());
                    }
                }
            }
        }
    }
}

fn peer_id_of(addr: &Multiaddr) -> Option<PeerId> {
    addr.iter().find_map(|p| match p {
        libp2p::multiaddr::Protocol::P2p(id) => Some(id),
        _ => None,
    })
}

fn handle_command(swarm: &mut Swarm, st: &mut Loop, cmd: Command) {
    match cmd {
        Command::Report(origin, verdict) => {
            if let Some((source, slot)) = origin.block_hint {
                if swarm.is_connected(&source) {
                    st.note_block_verdict(source, slot, verdict);
                }
            }
            if let Some((msg_id, source)) = origin.inner {
                swarm
                    .behaviour_mut()
                    .gossipsub
                    .report_message_validation_result(&msg_id, &source, verdict.into());
            }
        }
        Command::Broadcast(frame) => handle_broadcast(swarm, st, frame),
        Command::BroadcastBlock(prepared) => {
            let id = prepared.id();
            if let Some(payload) =
                prepared_block_payload_if_fresh(st, prepared.into_payload(), id)
            {
                publish(swarm, st.topics.blocks.clone(), payload, "blocks");
            }
        }
        Command::BroadcastTransaction(prepared) => {
            publish(
                swarm,
                st.topics.txs.clone(),
                prepared.into_payload(),
                "txs",
            );
        }
    }
}

fn handle_broadcast(
    swarm: &mut Swarm,
    st: &mut Loop,
    frame: Vec<u8>,
) {
    let Some((&tag, payload)) = frame.split_first() else { return };
    match tag {
        crate::net::FRAME_BLOCK => {
            // Re-gossip suppression. A block this node produced has a
            // content hash nobody has seen, so its own announcement is
            // never suppressed; a block that arrived on the mesh in the
            // last TTL would be refused by gossipsub's duplicate cache
            // anyway, after paying the hash of the whole body.
            if !outbound_block_is_fresh(st, payload, None) {
                return;
            }
            publish(swarm, st.topics.blocks.clone(), payload.to_vec(), "blocks");
        }
        crate::net::FRAME_ATT => {
            publish(swarm, st.topics.attestations.clone(), payload.to_vec(), "attestations");
        }
        crate::net::FRAME_TX => {
            publish(swarm, st.topics.txs.clone(), payload.to_vec(), "txs");
        }
        crate::net::FRAME_GET_BLOCKS => {
            if payload.len() != 8 {
                return;
            }
            // `payload.len() != 8` already returned above, so this conversion
            // cannot fail; the `else` arm keeps it panic-free by construction
            // rather than by an `unwrap`.
            let Ok(after_bytes) = payload.try_into() else { return };
            let after = u64::from_le_bytes(after_bytes);
            request_blocks(swarm, st, after);
        }
        _ => {}
    }
}

/// Consume the canonical payload carried by the private typed command. A
/// fresh block returns the same allocation for direct handoff to gossipsub;
/// suppression drops it without exposing a raw frame/id pairing API.
fn prepared_block_payload_if_fresh(
    st: &mut Loop,
    payload: Vec<u8>,
    id: [u8; 32],
) -> Option<Vec<u8>> {
    outbound_block_is_fresh(st, &payload, Some(id)).then_some(payload)
}

/// Apply outbound block suppression. Local production supplies the id already
/// bound to the encoded bytes by `PreparedBlockBroadcast`; the generic frame
/// API retains its historical best-effort decode and malformed-frame publish.
fn outbound_block_is_fresh(
    st: &mut Loop,
    payload: &[u8],
    prepared_block_id: Option<[u8; 32]>,
) -> bool {
    let id = prepared_block_id.or_else(|| {
        crate::codec::decode_envelope(payload)
            .ok()
            .map(|env| *env.block_id().as_bytes())
    });
    id.map_or(true, |id| st.note_block(id))
}

/// Per-message wire tracing, off unless `BLOCH_P2P_TRACE` is set.
///
/// Not `log`/`tracing`: this binary has no logging framework wired, and adding
/// one to get a diagnostic is a bigger decision than the diagnostic. The
/// closure keeps the formatting cost at zero when the switch is off.
fn trace(f: impl FnOnce() -> String) {
    use std::sync::OnceLock;
    static ON: OnceLock<bool> = OnceLock::new();
    if *ON.get_or_init(|| std::env::var_os("BLOCH_P2P_TRACE").is_some()) {
        eprintln!("p2p: {}", f());
    }
}

fn publish(swarm: &mut Swarm, topic: IdentTopic, data: Vec<u8>, name: &str) {
    let n = data.len();
    match swarm.behaviour_mut().gossipsub.publish(topic, data) {
        Ok(_) => trace(|| format!("→ published {n} bytes on {name}")),
        // Duplicate is expected and cheap to reach (we re-publish an
        // attestation released from the pending pool, for instance); it is not
        // an error worth a line per slot.
        Err(gossipsub::PublishError::Duplicate) => {}
        Err(e) => eprintln!("p2p: publish {name}: {e}"),
    }
}

/// Reserve one existing fanout slot for exploration independent of untrusted
/// height claims. A stable set of high-claiming peers cannot monopolize sync.
fn sync_targets(mut peers: Vec<PeerId>, heads: &HashMap<PeerId, u64>, rotation: &mut usize) -> Vec<PeerId> {
    if peers.is_empty() { return peers; }
    peers.sort_by_key(|p| p.to_bytes());
    let at = rotation.checked_rem(peers.len()).unwrap_or(0);
    let Some(explore) = peers.get(at).copied() else { return Vec::new() };
    *rotation = at.checked_add(1).and_then(|n| n.checked_rem(peers.len())).unwrap_or(0);
    peers.retain(|p| *p != explore);
    peers.sort_by_key(|p| (std::cmp::Reverse(heads.get(p).copied().unwrap_or(0)), p.to_bytes()));
    peers.truncate(SYNC_FANOUT.saturating_sub(1));
    // Exploration comes first so even one free request slot cannot be
    // consumed only by the untrusted-height preference.
    peers.insert(0, explore);
    peers
}

/// Keep bounded directed sync while giving every stable connected peer a turn.
/// Height preference remains a heuristic, not a validated statement of state.
fn request_blocks(swarm: &mut Swarm, st: &mut Loop, after_slot: u64) {
    let available = swarm.connected_peers().copied()
        .filter(|peer| !st.outgoing_sync.contains(peer)).collect();
    let peers = sync_targets(available, &st.peer_head, &mut st.sync_rotation);
    for peer in peers { request_peer_blocks(swarm, st, peer, after_slot); }
}

fn request_peer_blocks(swarm: &mut Swarm, st: &mut Loop, peer: PeerId, after_slot: u64) -> bool {
    let queued = st.outgoing_sync.enqueue(peer, after_slot);
    pump_sync_requests(swarm, st);
    queued
}

fn pump_sync_requests(swarm: &mut Swarm, st: &mut Loop) {
    st.outgoing_sync.dispatch(|peer, after_slot| swarm.behaviour_mut().sync.send_request(
        &peer, SyncRequest::GetBlocks { after_slot, limit: MAX_SYNC_BLOCKS as u32 },
    ));
}

/// Bound peer-controlled connection churn diagnostics. This helper owns only
/// formatting/output: connection counters, cleanup and sync scheduling must
/// remain outside its closure so suppression can never suppress state work.
fn connection_diagnostic(output: impl FnOnce()) {
    crate::net::rejection_log::emit(
        crate::net::rejection_log::Class::Connection,
        output,
    );
}

/// Returns false when the engine's receiver is gone (the node is shutting
/// down) — the loop then exits.
fn handle_swarm_event(
    swarm: &mut Swarm,
    st: &mut Loop,
    resp_tx: &tokio::sync::mpsc::UnboundedSender<(
        Option<(request_response::InboundRequestId, SyncPermit)>,
        request_response::ResponseChannel<SyncResponse>,
        SyncResponse,
    )>,
    ev: SwarmEvent<G4BehaviourEvent>,
) -> bool {
    match ev {
        SwarmEvent::NewListenAddr { address, .. } => {
            println!("p2p: listening on {address}");
        }
        SwarmEvent::ConnectionEstablished { peer_id, connection_id, ref endpoint, num_established, .. } => {
            connection_diagnostic(|| println!("p2p: connected {peer_id}"));
            if let libp2p::core::ConnectedPoint::Dialer { address, .. } = endpoint {
                // Only a dial to an address the operator configured: the
                // record is what says a peer is a configured one, and the
                // swarm also dials addresses a peer advertised itself
                // ([`ConfiguredAddrs`]).
                if st.configured.names(address, &peer_id) {
                    st.note_dialed(address.clone(), peer_id);
                }
            }
            if let libp2p::core::ConnectedPoint::Listener { send_back_addr, .. } = endpoint {
                // Every dial this node makes is to a configured address, so a
                // peer id in `dialed` is one of the operator's own peers.
                let dialed = st.dialed.values().any(|p| *p == peer_id);
                if !st.inbound_sources.admit(connection_id, &peer_id, send_back_addr, dialed) {
                    // Closed, not skipped: the bookkeeping below still runs so
                    // that `ConnectionClosed` undoes exactly what was done.
                    trace(|| format!("inbound {send_back_addr} refused: source at its share"));
                    let _ = swarm.close_connection(connection_id);
                } else if let Some(ip) = send_back_addr.iter().find_map(|p| match p {
                    libp2p::multiaddr::Protocol::Ip4(ip) => Some(IpAddr::V4(ip)),
                    libp2p::multiaddr::Protocol::Ip6(ip) => Some(IpAddr::V6(ip)),
                    _ => None,
                }) {
                    // Bloch Sentinel ban (node-local; a no-op unless enabled).
                    if crate::sentinel::refuse_inbound_libp2p(ip, dialed) {
                        let _ = swarm.close_connection(connection_id);
                    }
                }
            }
            // DO NOT call `gossipsub.add_explicit_peer()` here — see this
            // module's header. An explicit peer is excluded from mesh
            // construction and is PRUNED when it GRAFTs; marking every
            // connection explicit is what made the Genesis-3 mesh unbuildable
            // on 2026-08-07. gossipsub learns about the peer on its own.
            //
            // Ask what we are missing, immediately. This is the restart path:
            // a node that comes back with a short log gets the rest from the
            // first peer it reaches, without waiting for the engine's sync
            // timer.
            // ONE WALK PER PEER, NOT PER CONNECTION.
            //
            // libp2p keeps more than one connection to the same peer — when both
            // sides dial, each ends up with an inbound and an outbound — and this
            // event fires once per CONNECTION. Sending the request on every one
            // started the whole sync walk twice against the same peer, so every
            // block arrived twice and each duplicate spent a page of the
            // MAX_PAGES_WITHOUT_PROGRESS budget. Measured on a two-node harness: a
            // restarted node asking for slots 61..200 received 61..188 plus a
            // second copy of 61..72, and never reached the tip.
            //
            // `num_established` counts connections to THIS peer including the one
            // just opened, so `== 1` is the first. ConnectionClosed below already
            // reads the same counter the other way round.
            if num_established.get() == 1 {
                // First connection to this peer: one new peer, counted once.
                // Counting connections instead would double every pair that
                // dialled each other, and `--transport dual`'s whole claim is
                // a number an operator can compare against a peer list.
                st.peers_live.fetch_add(1, Ordering::AcqRel);
                let after = st.head_slot.load(Ordering::Relaxed);
                request_peer_blocks(swarm, st, peer_id, after);
            }
        }
        SwarmEvent::ConnectionClosed { peer_id, connection_id, num_established, cause, .. } => {
            st.inbound_sources.release(&connection_id);
            if num_established == 0 {
                // Last connection to this peer gone: symmetric with the
                // `== 1` increment above. `saturating` in effect, via
                // fetch_update, because a counter that wraps to usize::MAX
                // would read as a fully connected node forever.
                let _ = st.peers_live.fetch_update(
                    Ordering::AcqRel,
                    Ordering::Acquire,
                    |n| Some(n.saturating_sub(1)),
                );
                st.forget_peer(&peer_id);
                pump_sync_requests(swarm, st);
                // The cause is the whole diagnostic value of this line. A bare
                // "disconnected" is what made the Genesis-3 yamux stream-cap
                // failure take days to find: the transport was terminating
                // connections and the log said only that peers came and went.
                match cause {
                    Some(e) => connection_diagnostic(|| {
                        println!("p2p: disconnected {peer_id}: {e}")
                    }),
                    None => connection_diagnostic(|| {
                        println!("p2p: disconnected {peer_id} (closed cleanly)")
                    }),
                }
            }
        }
        SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
            // Loud only while this node has NOBODY, which is the state an
            // operator has to act on. With a peer already established, a failed
            // dial is usually libp2p's TCP port reuse colliding with the
            // connection that exists (EADDRINUSE on the local bind) or a
            // simultaneous dial from both ends — noise that reads exactly like
            // a real outage and would teach an operator to ignore the line.
            if swarm.connected_peers().next().is_none() {
                connection_diagnostic(|| {
                    eprintln!("p2p: NO PEERS — dial failed ({peer_id:?}): {error}")
                });
            } else {
                trace(|| format!("dial failed ({peer_id:?}): {error}"));
            }
        }
        SwarmEvent::IncomingConnectionError { error, send_back_addr, .. } => {
            connection_diagnostic(|| {
                eprintln!("p2p: inbound connection from {send_back_addr} failed: {error}")
            });
        }
        SwarmEvent::Behaviour(G4BehaviourEvent::Identify(identify::Event::Received {
            peer_id,
            info,
            ..
        })) => {
            // Identify addresses are untrusted hints, not proof that this
            // peer owns configured addresses. Do not overwrite redial state.
            let _ = (peer_id, info);
        }
        SwarmEvent::Behaviour(G4BehaviourEvent::Gossipsub(gossipsub::Event::Message {
            propagation_source,
            message_id,
            message,
        })) => {
            return on_gossip(swarm, st, propagation_source, message_id, message);
        }
        SwarmEvent::Behaviour(G4BehaviourEvent::Sync(request_response::Event::Message {
            peer,
            connection_id,
            message,
        })) => match message {
            request_response::Message::Request { request_id, request, channel } => {
                let source = st.inbound_sources.charged_source(&connection_id);
                serve_sync(st, resp_tx.clone(), peer, source, request_id, request, channel);
            }
            request_response::Message::Response { request_id, response } => {
                // Ignore an old connection generation without releasing a
                // newer request under the same authenticated peer identity.
                if !st.outgoing_sync.finish(&peer, request_id) { return true; }
                let SyncResponse::Blocks { envelopes } = response;
                let was_full = envelopes.len() >= MAX_SYNC_BLOCKS;
                let mut highest = 0u64;
                let mut page_complete = true;
                for bytes in envelopes {
                    match admit_sync_envelope(st, peer, &bytes) {
                        SyncEnvelopeAdmission::Admitted { slot, engine_alive } => {
                            highest = highest.max(slot);
                            if !engine_alive {
                                return false;
                            }
                        }
                        SyncEnvelopeAdmission::Saturated => {
                            // The remainder of this page is recoverable from
                            // the applied head. Do not decode work that cannot
                            // enter the engine, and do not page-chase past the
                            // gap this local overload just created.
                            page_complete = false;
                            break;
                        }
                        SyncEnvelopeAdmission::Malformed(e) => {
                            crate::net::rejection_log::emit(crate::net::rejection_log::Class::Block, || eprintln!("p2p: undecodable block in sync response from {peer}: {e}"));
                            page_complete = false;
                            break;
                        }
                    }
                }
                // Cold start: a full page means the peer has more. Ask for the
                // next one now, from the SAME peer, instead of waiting for the
                // engine's sync timer — that is the difference between "a
                // request from genesis is accepted" and "a node can actually
                // sync from genesis". A short page ends the walk.
                if was_full && page_complete && highest > 0 && st.may_chase_page(peer) {
                    request_peer_blocks(swarm, st, peer, highest);
                }
                pump_sync_requests(swarm, st);
            }
        },
        SwarmEvent::Behaviour(G4BehaviourEvent::Sync(request_response::Event::OutboundFailure {
            peer,
            request_id,
            error,
            ..
        })) => {
            st.outgoing_sync.finish(&peer, request_id);
            pump_sync_requests(swarm, st);
            // A peer that does not speak /bloch-g4/sync/1 is not a Genesis-4
            // node. Nothing to fall back to — deliberately: Genesis-3
            // compatibility is not a goal, it is the thing the prefix prevents.
            crate::net::rejection_log::emit(crate::net::rejection_log::Class::Sync, || eprintln!("p2p: sync request to {peer} failed: {error}"));
        }
        // The two ways an answer handed to libp2p ends. Either one returns the
        // in-flight slot and the reserved bytes; see `deliver_sync_answer`.
        SwarmEvent::Behaviour(G4BehaviourEvent::Sync(request_response::Event::ResponseSent {
            request_id,
            ..
        })) => {
            finish_sync_answer(&mut st.sync_awaiting_write, &mut st.sync_limiter, &request_id);
        }
        SwarmEvent::Behaviour(G4BehaviourEvent::Sync(request_response::Event::InboundFailure {
            peer,
            request_id,
            error,
            ..
        })) => {
            // An answer that was handed over and never read is the one
            // failure the peer's source is charged for.
            if matches!(error, request_response::InboundFailure::Timeout) {
                if let Some(permit) = st.sync_awaiting_write.get(&request_id) {
                    st.sync_limiter.note_unread(permit, Instant::now());
                }
            }
            finish_sync_answer(&mut st.sync_awaiting_write, &mut st.sync_limiter, &request_id);
            trace(|| format!("sync answer to {peer} not delivered: {error}"));
        }
        _ => {}
    }
    true
}

/// Map one gossip message onto an engine event, reporting the verdict the edge
/// can already decide.
///
/// Transactions are judged here (does it decode?) and relayed at once. Blocks
/// and attestations are handed to the engine with their [`Origin`] and are
/// **not** relayed until it answers — that is the whole point of
/// `validate_messages()`, and the reason `gossip.rs` can be the admission
/// control rather than a library nobody calls. Undecodable bytes on any of the
/// three topics are still a `Reject` at the edge: there is nothing to hand
/// over.
fn on_gossip(
    swarm: &mut Swarm,
    st: &mut Loop,
    source: PeerId,
    message_id: MessageId,
    message: gossipsub::Message,
) -> bool {
    let topic = message.topic.clone();
    let report = |swarm: &mut Swarm, v: Verdict| {
        swarm
            .behaviour_mut()
            .gossipsub
            .report_message_validation_result(&message_id, &source, v.into());
    };

    // Charge the bounded wire bytes before any canonical decoder allocates or
    // walks attacker-controlled collections. Saturation is local overload,
    // not proof of peer misconduct, so it is Ignore rather than Reject.
    let class = if topic == st.topics.blocks.hash() {
        crate::net::EventClass::Block
    } else if topic == st.topics.attestations.hash() {
        crate::net::EventClass::Attestation
    } else if topic == st.topics.txs.hash() {
        crate::net::EventClass::Transaction
    } else {
        report(swarm, Verdict::Ignore);
        return true;
    };
    let Some(reservation) = st.budget.reserve_peer_frame(
        class,
        message.data.len(),
        source.to_bytes(),
    ) else {
        report(swarm, Verdict::Ignore);
        return true;
    };

    if topic == st.topics.blocks.hash() {
        match crate::codec::decode_envelope(&message.data) {
            Ok(env) => {
                // No verdict yet — this is the block half of the same
                // deferred-judgement contract the attestation arm below runs
                // on. Decodability used to be enough to relay, so a block that
                // could not possibly be honest (a header that does not commit
                // to its own body, a `header.slot` from the far future) was
                // still forwarded once by every node that saw it, free of
                // charge to whoever wrote it. `Engine::ingest_judged` answers
                // now, and `Handle::report` is what finally relays it.
                trace(|| {
                    format!("← block slot {} from {source}", env.header.slot)
                });
                let slot = env.header.slot;
                let block_id = *env.block_id().as_bytes();
                let origin =
                    Origin::gossip_block(message_id.clone(), source, slot, st.is_configured_peer(&source));
                let mut event = NetEvent::Block(env, origin);
                if crate::net::queued_bytes(&event) != message.data.len() {
                    report(swarm, Verdict::Reject);
                    return true;
                }
                let NetEvent::Block(_, origin) = &mut event else { unreachable!() };
                origin.set_reservation(reservation);
                st.note_block(block_id);
                return match st.emit(event, source) {
                    Some(alive) => alive,
                    None => { report(swarm, Verdict::Ignore); true }
                };
            }
            Err(e) => {
                // Undecodable bytes on the block topic cannot come from a
                // compliant node: that is a Reject, and P4 counts it.
                crate::net::rejection_log::emit(crate::net::rejection_log::Class::Block, || eprintln!("p2p: undecodable block from {source}: {e}"));
                report(swarm, Verdict::Reject);
            }
        }
    } else if topic == st.topics.attestations.hash() {
        let mut r = crate::codec::Reader::new(&message.data);
        match crate::codec::decode_attestation(&mut r).and_then(|a| r.finish().map(|()| a)) {
            Ok(att) => {
                // No verdict yet. The engine decides through `gossip.rs` and
                // calls `Handle::report`, which is what finally relays it.
                let origin = Origin {
                    inner: Some((message_id.clone(), source)),
                    block_hint: None,
                    reservation: None,
                    directed_block: false,
                    configured_peer: false,
                    mesh_connection: None,
                };
                let mut event = NetEvent::Attestation(att, origin);
                if crate::net::queued_bytes(&event) != message.data.len() {
                    report(swarm, Verdict::Reject);
                    return true;
                }
                let NetEvent::Attestation(_, origin) = &mut event else { unreachable!() };
                origin.set_reservation(reservation);
                return match st.emit(event, source) {
                    Some(alive) => alive,
                    None => { report(swarm, Verdict::Ignore); true }
                };
            }
            Err(e) => {
                crate::net::rejection_log::emit(crate::net::rejection_log::Class::Attestation, || eprintln!("p2p: undecodable attestation from {source}: {e}"));
                report(swarm, Verdict::Reject);
            }
        }
    } else if topic == st.topics.txs.hash() {
        match bloch_pos_committee::transition::PosTransaction::from_canonical_bytes(&message.data) {
            Ok(tx) => {
                // Decode is not authorization. In particular, funded admission
                // needs the engine's UTXO view before gossipsub may relay it.
                let origin = Origin {
                    inner: Some((message_id.clone(), source)),
                    block_hint: None,
                    reservation: None,
                    directed_block: false,
                    configured_peer: false,
                    mesh_connection: None,
                };
                let mut event = NetEvent::Transaction(tx, origin);
                if crate::net::queued_bytes(&event) != message.data.len() {
                    report(swarm, Verdict::Reject);
                    return true;
                }
                let NetEvent::Transaction(_, origin) = &mut event else { unreachable!() };
                origin.set_reservation(reservation);
                return match st.emit(event, source) {
                    Some(alive) => alive,
                    None => { report(swarm, Verdict::Ignore); true }
                };
            }
            Err(e) => {
                crate::net::rejection_log::emit(crate::net::rejection_log::Class::Transaction, || eprintln!("p2p: undecodable transaction from {source}: {e}"));
                report(swarm, Verdict::Reject);
            }
        }
    }
    true
}

/// Result of charging and decoding one block from a directed sync page.
///
/// The response frame is already bounded by [`MAX_SYNC_FRAME`] and
/// [`MAX_SYNC_BLOCKS`], but the envelope decoder still walks and allocates
/// attacker-controlled collections. Charge its bounded encoded length before
/// that work, exactly as the gossip receive path does. The guard travels with
/// the event so [`Loop::emit`] neither double-charges nor loses the reservation
/// on channel failure.
enum SyncEnvelopeAdmission {
    Admitted { slot: u64, engine_alive: bool },
    Saturated,
    Malformed(crate::codec::DecodeErr),
}

fn admit_sync_envelope(st: &Loop, peer: PeerId, bytes: &[u8]) -> SyncEnvelopeAdmission {
    let Some(reservation) = st.budget.reserve_peer_frame(
        crate::net::EventClass::Block,
        bytes.len(),
        peer.to_bytes(),
    ) else {
        return SyncEnvelopeAdmission::Saturated;
    };
    let env = match crate::codec::decode_envelope(bytes) {
        Ok(env) => env,
        Err(e) => return SyncEnvelopeAdmission::Malformed(e),
    };
    let slot = env.header.slot;
    let origin = Origin::sync_block(peer, slot, st.is_configured_peer(&peer));
    let mut event = NetEvent::Block(env, origin);
    if crate::net::queued_bytes(&event) != bytes.len() {
        return SyncEnvelopeAdmission::Malformed(crate::codec::DecodeErr(
            "sync envelope is not canonical",
        ));
    }
    let NetEvent::Block(_, origin) = &mut event else { unreachable!() };
    origin.set_reservation(reservation);
    let engine_alive = st.emit(event, peer).unwrap_or(false);
    SyncEnvelopeAdmission::Admitted { slot, engine_alive }
}

fn has_source_reservation(ev: &NetEvent) -> bool {
    match ev {
        NetEvent::Block(_, origin)
        | NetEvent::Attestation(_, origin)
        | NetEvent::Transaction(_, origin) => origin.reservation.is_some(),
    }
}

/// Answer a `get-blocks` off the blocking pool, capped in both blocks and
/// bytes, then hand the response back to the swarm loop to write.
fn serve_sync(
    st: &mut Loop,
    resp_tx: tokio::sync::mpsc::UnboundedSender<(
        Option<(request_response::InboundRequestId, SyncPermit)>,
        request_response::ResponseChannel<SyncResponse>,
        SyncResponse,
    )>,
    peer: PeerId,
    source: Option<IpAddr>,
    request_id: request_response::InboundRequestId,
    request: SyncRequest,
    channel: request_response::ResponseChannel<SyncResponse>,
) {
    let SyncRequest::GetBlocks { after_slot, limit } = request;
    // Admission BEFORE the blocking task is spawned and before the log is
    // touched: the whole point is that a refused request costs this node a
    // hash lookup, not a disk read and a pool thread. The permit it mints is
    // what `read_sync_page` demands, so this check cannot be edited away
    // without the serving path ceasing to compile.
    let permit = match st.sync_limiter.begin_from(peer, source, Instant::now()) {
        Ok(permit) => permit,
        Err(why) => {
            let (permit, answer) = refusal_answer(peer, why);
            let _ = resp_tx.send((permit.map(|p| (request_id, p)), channel, answer));
            return;
        }
    };
    let dir = st.data_dir.clone();
    let limit = (limit as usize).min(MAX_SYNC_BLOCKS);
    tokio::task::spawn_blocking(move || {
        let envelopes = read_sync_page(&dir, &permit, after_slot, limit);
        let _ = resp_tx.send((
            Some((request_id, permit)),
            channel,
            SyncResponse::Blocks { envelopes },
        ));
    });
}

/// Bytes a built answer holds in memory until it is written: the envelopes
/// plus the `Vec` header of each.
fn sync_response_bytes(resp: &SyncResponse) -> u64 {
    let SyncResponse::Blocks { envelopes } = resp;
    envelopes.iter().fold(0u64, |sum, e| {
        sum.saturating_add((e.len() as u64).saturating_add(std::mem::size_of::<Vec<u8>>() as u64))
    })
}

/// Hand a built answer to libp2p, keeping its permit until the write ends.
///
/// The permit used to be released here, as soon as the answer was BUILT. But
/// libp2p then holds the answer (up to [`MAX_SYNC_FRAME`]) in the inbound
/// stream task until the peer reads it or the request timeout fires, so the
/// in-flight cap covered the disk read only: a peer that asked at the allowed
/// rate and never read made this node hold one answer per admitted request.
/// Now the permit is parked under the inbound request id and released by
/// [`finish_sync_answer`] on `ResponseSent` or `InboundFailure`.
///
/// Every exit releases exactly once, so a peer that hangs up mid-answer still
/// cannot leak its own budget away (the property the early release was there
/// for):
///
/// * the request already failed while the answer was being built (timeout,
///   connection closed) — libp2p has emitted its one event for it and will
///   emit no other, which is what `is_pending_inbound` reports: release now;
/// * `send_response` returns `Err` (the stream task is already gone):
///   release now — the event for it, if still queued, finds nothing parked;
/// * otherwise libp2p still tracks the request and owes exactly one of
///   `ResponseSent` / `InboundFailure` (the latter also on connection close).
///
/// `None` is a REFUSED request riding the same channel — it never took a
/// slot, so it must not give one back.
fn deliver_sync_answer(
    swarm: &mut Swarm,
    st: &mut Loop,
    permit: Option<(request_response::InboundRequestId, SyncPermit)>,
    channel: request_response::ResponseChannel<SyncResponse>,
    resp: SyncResponse,
) {
    let Some((request_id, mut permit)) = permit else {
        let _ = swarm.behaviour_mut().sync.send_response(channel, resp);
        return;
    };
    st.sync_limiter.settle(&mut permit, sync_response_bytes(&resp));
    let sync = &mut swarm.behaviour_mut().sync;
    if sync.is_pending_inbound(&permit.peer, &request_id)
        && sync.send_response(channel, resp).is_ok()
    {
        hold_sync_permit(&mut st.sync_awaiting_write, &mut st.sync_limiter, request_id, permit);
    } else {
        st.sync_limiter.release(permit);
    }
}

/// Park the permit of an answer that is being written. Generic over the key
/// only so the tests can drive it: an `InboundRequestId` cannot be built
/// outside libp2p.
fn hold_sync_permit<K: std::hash::Hash + Eq>(
    awaiting: &mut HashMap<K, SyncPermit>,
    limiter: &mut SyncLimiter,
    id: K,
    permit: SyncPermit,
) {
    // Ids are unique per behaviour, so nothing is ever displaced; if one
    // were, releasing it is what keeps the accounting exact.
    if let Some(displaced) = awaiting.insert(id, permit) {
        limiter.release(displaced);
    }
}

/// The answer for `id` was sent or failed: release its permit, once. An id
/// with nothing parked is a refusal, or an answer already released by
/// [`deliver_sync_answer`], and frees nothing.
fn finish_sync_answer<K: std::hash::Hash + Eq>(
    awaiting: &mut HashMap<K, SyncPermit>,
    limiter: &mut SyncLimiter,
    id: &K,
) {
    if let Some(permit) = awaiting.remove(id) {
        limiter.release(permit);
    }
}

/// What a REFUSED `get-blocks` is answered with: an empty page and **no
/// permit**.
///
/// The `None` is the whole point and is why this is a function rather than two
/// inline lines. Refusals ride the same response channel as real answers, and
/// the swarm loop parks and later releases an in-flight slot for whatever
/// permit comes back down it — so a refusal that carried a releasable token would hand the flooder a slot
/// per refusal it provoked, and the in-flight cap it had just tripped would
/// stop binding. Pinned by `refused_requests_do_not_free_in_flight_slots`.
fn refusal_answer(peer: PeerId, why: SyncRefusal) -> (Option<SyncPermit>, SyncResponse) {
    crate::net::rejection_log::emit(crate::net::rejection_log::Class::Sync, || eprintln!("p2p: refusing get-blocks from {peer}: {why:?}"));
    (None, SyncResponse::Blocks { envelopes: Vec::new() })
}

/// Read one answer off the block log: the whole of the serving side's contact
/// with storage, and the reason [`SyncPermit`] exists.
///
/// `after_slot = 0` is the from-genesis case and is served like any other:
/// there is no "recent only" path and no datadir donation. The work is
/// proportional to the page — `Store::blocks_after` finds the window through
/// the `blocks.idx` slot → offset index rather than walking the log to it —
/// so a request that selects nothing (`after_slot = u64::MAX`, the amplifier)
/// opens the log and reads no frames at all.
fn read_sync_page(
    dir: &Path,
    permit: &SyncPermit,
    after_slot: u64,
    limit: usize,
) -> Vec<Vec<u8>> {
    let _ = permit; // held for the whole read; see `SyncPermit`
    match crate::store::Store::blocks_after_p2p(
        dir,
        after_slot,
        limit,
        (MAX_SYNC_FRAME as usize).saturating_sub(1024),
        4,
    ) {
        Ok(page) => page,
        Err(e) => {
            eprintln!("p2p: serving get-blocks failed: {e}");
            Vec::new()
        }
    }
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    struct ShortAsyncReader {
        bytes: Vec<u8>,
        at: usize,
        fail_at: Option<usize>,
    }

    impl AsyncRead for ShortAsyncReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            out: &mut [u8],
        ) -> std::task::Poll<io::Result<usize>> {
            if self.fail_at == Some(self.at) {
                return std::task::Poll::Ready(Err(io::Error::other(
                    "injected response read failure",
                )));
            }
            if self.at == self.bytes.len() {
                return std::task::Poll::Ready(Ok(0));
            }
            // Split fixed headers byte by byte, but keep the large case cheap
            // while still exercising repeated payload reads.
            let cap = if out.len() <= 5 { 1 } else { 4_093 };
            let available = self.bytes.len().saturating_sub(self.at);
            let take = out.len().min(available).min(cap);
            let end = self.at.saturating_add(take);
            out[..take].copy_from_slice(&self.bytes[self.at..end]);
            self.at = end;
            std::task::Poll::Ready(Ok(take))
        }
    }

    #[test]
    fn sync_wire_len_rejects_u32_overflow_without_payload_allocation() {
        assert_eq!(sync_wire_len(u32::MAX as usize).unwrap(), u32::MAX);
        if let Some(over) = (u32::MAX as usize).checked_add(1) {
            assert_eq!(sync_wire_len(over).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn sync_request_streams_fixed_oracle_across_short_io_and_preserves_errors() {
        struct OneByteReader {
            bytes: Vec<u8>,
            at: usize,
            fail_at: Option<usize>,
        }

        impl AsyncRead for OneByteReader {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                out: &mut [u8],
            ) -> std::task::Poll<io::Result<usize>> {
                if self.fail_at == Some(self.at) {
                    return std::task::Poll::Ready(Err(io::Error::other(
                        "injected request read failure",
                    )));
                }
                if self.at == self.bytes.len() {
                    return std::task::Poll::Ready(Ok(0));
                }
                out[0] = self.bytes[self.at];
                self.at = self.at.saturating_add(1);
                std::task::Poll::Ready(Ok(1))
            }
        }

        #[derive(Default)]
        struct OneByteWriter {
            bytes: Vec<u8>,
            writes: usize,
        }

        impl AsyncWrite for OneByteWriter {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                bytes: &[u8],
            ) -> std::task::Poll<io::Result<usize>> {
                self.writes = self.writes.saturating_add(1);
                self.bytes.push(bytes[0]);
                std::task::Poll::Ready(Ok(1))
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }

            fn poll_close(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }

        futures::executor::block_on(async {
            let request = SyncRequest::GetBlocks { after_slot: 4242, limit: 64 };
            let oracle = encode_sync_request(&request);
            assert_eq!(oracle.as_slice(), sync_request_bytes(&request));

            let mut reader = OneByteReader { bytes: oracle.clone(), at: 0, fail_at: None };
            assert_eq!(read_sync_request(&mut reader).await.unwrap(), request);

            let mut writer = OneByteWriter::default();
            write_sync_request(&mut writer, &request).await.unwrap();
            assert_eq!(writer.bytes, oracle);
            assert_eq!(writer.writes, 13, "fixture must force every byte through write_all");

            for truncated in [Vec::new(), writer.bytes[..12].to_vec()] {
                let mut reader = OneByteReader { bytes: truncated, at: 0, fail_at: None };
                assert_eq!(
                    read_sync_request(&mut reader).await.unwrap_err().kind(),
                    io::ErrorKind::InvalidData,
                );
            }

            let mut trailing = writer.bytes.clone();
            trailing.push(0xA5);
            let mut reader = OneByteReader { bytes: trailing, at: 0, fail_at: None };
            assert_eq!(
                read_sync_request(&mut reader).await.unwrap_err().kind(),
                io::ErrorKind::InvalidData,
            );

            let mut reader = OneByteReader {
                bytes: writer.bytes,
                at: 0,
                fail_at: Some(5),
            };
            assert_eq!(
                read_sync_request(&mut reader).await.unwrap_err().kind(),
                io::ErrorKind::Other,
            );
        });
    }

    #[test]
    fn sync_response_writer_streams_oracle_bytes_across_short_writes() {
        #[derive(Default)]
        struct ShortAsyncWriter {
            bytes: Vec<u8>,
            writes: Vec<(usize, usize)>,
        }

        impl AsyncWrite for ShortAsyncWriter {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                bytes: &[u8],
            ) -> std::task::Poll<io::Result<usize>> {
                // Split every codec header and also make a large envelope
                // cross many polls without making the regression expensive.
                let cap = if bytes.len() <= 5 { 1 } else { 4_093 };
                let accepted = bytes.len().min(cap);
                self.writes.push((bytes.len(), accepted));
                self.bytes.extend_from_slice(&bytes[..accepted]);
                std::task::Poll::Ready(Ok(accepted))
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }

            fn poll_close(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }

        let cases = [
            SyncResponse::Blocks { envelopes: Vec::new() },
            SyncResponse::Blocks {
                envelopes: vec![vec![1, 2, 3], Vec::new(), vec![9; 100]],
            },
            SyncResponse::Blocks { envelopes: vec![vec![0xA5; 1 << 20]] },
        ];
        for response in cases {
            let expected = encode_sync_response(&response);
            let expected_response = response.clone();
            let mut writer = ShortAsyncWriter::default();
            futures::executor::block_on(write_sync_response(&mut writer, response)).unwrap();

            assert_eq!(writer.bytes, expected, "streamed response diverged from codec oracle");
            assert_eq!(decode_sync_response(&writer.bytes).unwrap(), expected_response);
            assert!(writer.writes.iter().any(|(offered, accepted)| accepted < offered),
                "fixture must exercise AsyncWrite short-write retries");
        }
    }

    #[test]
    fn sync_response_reader_streams_oracle_values_across_short_reads() {
        futures::executor::block_on(async {
            let cases = [
                SyncResponse::Blocks { envelopes: Vec::new() },
                SyncResponse::Blocks {
                    envelopes: vec![vec![1, 2, 3], Vec::new(), vec![9; 100]],
                },
                SyncResponse::Blocks { envelopes: vec![vec![0xA5; 1 << 20]] },
            ];
            for expected in cases {
                let wire = encode_sync_response(&expected);
                let oracle = decode_sync_response(&wire).unwrap();
                let mut reader = ShortAsyncReader { bytes: wire, at: 0, fail_at: None };
                assert_eq!(read_sync_response(&mut reader).await.unwrap(), oracle);
            }
        });
    }

    #[test]
    fn audit_streaming_sync_cap_requires_actual_eof() {
        futures::executor::block_on(async {
            // A syntactically valid response that ends exactly at the cap.
            // The envelope is opaque at this framing layer (decoded later).
            let response = SyncResponse::Blocks {
                envelopes: vec![vec![0; MAX_SYNC_FRAME as usize - 9]],
            };
            let mut wire = encode_sync_response(&response);
            assert_eq!(wire.len() as u64, MAX_SYNC_FRAME);
            assert_eq!(
                read_sync_response(&mut futures::io::Cursor::new(&wire)).await.unwrap(),
                response,
            );

            // Previously both distinct streams produced the same accepted
            // bytes: `take(cap)` hid this trailing byte from strict decoding.
            wire.push(0xA5);
            let error = read_sync_response(&mut futures::io::Cursor::new(&wire)).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);

            // Declared wire length is cap + 1. Only the framing bytes exist:
            // refusal must happen before allocating or reading the body.
            let over_len = (MAX_SYNC_FRAME - 8) as u32;
            let mut over = vec![SYNC_TAG_BLOCKS];
            over.extend_from_slice(&1u32.to_le_bytes());
            over.extend_from_slice(&over_len.to_le_bytes());
            let error = read_sync_response(&mut futures::io::Cursor::new(over)).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        });
    }

    #[test]
    fn audit_streaming_sync_rejects_caps_truncation_and_preserves_io_errors() {
        futures::executor::block_on(async {
            let mut over_count = vec![SYNC_TAG_BLOCKS];
            over_count.extend_from_slice(&((MAX_SYNC_BLOCKS as u32) + 1).to_le_bytes());
            assert_eq!(
                read_sync_response(&mut futures::io::Cursor::new(over_count))
                    .await.unwrap_err().kind(),
                io::ErrorKind::InvalidData,
            );

            let mut one_missing_len = vec![SYNC_TAG_BLOCKS];
            one_missing_len.extend_from_slice(&1u32.to_le_bytes());
            let mut one_short_body = one_missing_len.clone();
            one_short_body.extend_from_slice(&3u32.to_le_bytes());
            one_short_body.extend_from_slice(&[1, 2]);
            for truncated in [Vec::new(), vec![SYNC_TAG_BLOCKS], one_missing_len, one_short_body] {
                assert_eq!(
                    read_sync_response(&mut futures::io::Cursor::new(truncated))
                        .await.unwrap_err().kind(),
                    io::ErrorKind::InvalidData,
                );
            }

            let mut failing = ShortAsyncReader {
                bytes: {
                    let mut bytes = vec![SYNC_TAG_BLOCKS];
                    bytes.extend_from_slice(&1u32.to_le_bytes());
                    bytes
                },
                at: 0,
                fail_at: Some(5),
            };
            assert_eq!(
                read_sync_response(&mut failing).await.unwrap_err().kind(),
                io::ErrorKind::Other,
            );
        });
    }

    /// THE regression test for mesh defect (b) of 2026-08-07.
    ///
    /// It asserts twice: that the library default really does carry the
    /// poisonous P3/P3b (so the test is testing something), and that no topic
    /// this node configures inherits it. If the first assertion ever fails
    /// upstream, this test should be re-read, not deleted.
    #[test]
    fn score_params_have_no_p3() {
        let d = TopicScoreParams::default();
        assert!(
            d.mesh_message_deliveries_weight < 0.0,
            "upstream default no longer arms P3 — re-read this test before trusting it"
        );
        assert!(
            d.mesh_message_deliveries_threshold > 0.0,
            "upstream default no longer sets a P3 threshold — re-read this test"
        );

        let params = peer_score_params(false);
        assert_eq!(params.topics.len(), 3, "all three Genesis-4 topics must be scored");
        for (topic, t) in &params.topics {
            assert_eq!(
                t.mesh_message_deliveries_weight, 0.0,
                "P3 is armed on {topic:?}: a 30 s slot chain graylists its whole mesh"
            );
            assert_eq!(
                t.mesh_failure_penalty_weight, 0.0,
                "P3b is armed on {topic:?}"
            );
            assert_eq!(t.mesh_message_deliveries_threshold, 0.0, "P3 threshold left set on {topic:?}");
            assert!(
                t.mesh_message_deliveries_activation.is_zero(),
                "P3 activation left set on {topic:?}"
            );
            // The penalty that SHOULD exist, so "disable everything" cannot
            // pass this test.
            assert!(
                t.invalid_message_deliveries_weight < 0.0,
                "P4 disabled on {topic:?}: a Reject would cost the peer nothing"
            );
        }
    }

    /// **The serving-side bound for H5.** One peer must not be able to make
    /// this node answer `get-blocks` as fast as it can ask.
    ///
    /// Asserted against injected time rather than a sleep, so the refill
    /// arithmetic itself is under test and the test does not take a second to
    /// run. Both limits are asserted separately, because they bound different
    /// things and a single one would let the other regress silently: the
    /// in-flight cap bounds concurrent blocking-pool work, the bucket bounds
    /// the sustained rate.
    #[test]
    fn sync_limiter_bounds_in_flight_and_rate() {
        let mut lim = SyncLimiter::default();
        let peer = PeerId::random();
        let t0 = Instant::now();

        // Concurrency: the cap is reached with answers still open, and one
        // finishing frees exactly one slot.
        let mut open = Vec::new();
        for i in 0..MAX_INFLIGHT_SYNC_PER_PEER {
            match lim.begin(peer, t0) {
                Ok(permit) => open.push(permit),
                Err(why) => panic!("in-flight answer {i} refused: {why:?}"),
            }
        }
        assert_eq!(
            lim.begin(peer, t0).err(),
            Some(SyncRefusal::TooManyInFlight),
            "a peer opened more concurrent answers than MAX_INFLIGHT_SYNC_PER_PEER"
        );
        lim.release(open.pop().expect("a permit is open"));
        let regained = lim.begin(peer, t0).expect("finishing an answer freed no slot");
        open.push(regained);
        for permit in open.drain(..) {
            lim.release(permit);
        }

        // Rate: the burst is finite, and it is the burst.
        // Bounded, not `while let`: a limiter with its bucket disarmed would
        // otherwise spin here forever instead of failing.
        let mut answered = MAX_INFLIGHT_SYNC_PER_PEER + 1; // spent above
        while answered < 10_000 {
            match lim.begin(peer, t0) {
                Ok(permit) => {
                    lim.release(permit);
                    answered += 1;
                }
                Err(_) => break,
            }
        }
        assert_eq!(
            lim.begin(peer, t0).err(),
            Some(SyncRefusal::RateLimited),
            "the bucket refused for the wrong reason"
        );
        assert_eq!(
            answered as f64, SYNC_ANSWER_BURST,
            "a peer took {answered} answers with no time passing; the burst is \
             {SYNC_ANSWER_BURST}"
        );

        // And it refills at the stated rate, not faster.
        let later = t0 + Duration::from_secs(1);
        let mut refilled = 0usize;
        while refilled < 10_000 {
            match lim.begin(peer, later) {
                Ok(permit) => {
                    lim.release(permit);
                    refilled += 1;
                }
                Err(_) => break,
            }
        }
        assert_eq!(
            refilled as f64, SYNC_ANSWERS_PER_SEC,
            "one second bought {refilled} answers, not SYNC_ANSWERS_PER_SEC"
        );

        // The limit is PER PEER: one peer spending its budget must not be
        // able to stop this node serving anybody else, which would turn the
        // defence into the denial of service it exists to prevent.
        let honest = PeerId::random();
        let permit = lim.begin(honest, later).expect("one greedy peer starved another");
        lim.release(permit);
    }

    /// The limiter's own memory is bounded by the connected set: a peer is
    /// forgotten when its last connection closes, but not while an answer is
    /// still being built for it (that would refund its budget mid-flight).
    #[test]
    fn sync_limiter_forgets_disconnected_peers() {
        let mut lim = SyncLimiter::default();
        let peer = PeerId::random();
        let now = Instant::now();
        let permit = lim.begin(peer, now).expect("first request");
        assert_eq!(lim.tracked(), 1);
        lim.forget(&peer);
        assert_eq!(lim.tracked(), 1, "forgot a peer with an answer still in flight");
        lim.release(permit);
        lim.forget(&peer);
        assert_eq!(lim.tracked(), 0, "a disconnected peer's bucket is never released");
    }

    #[test]
    fn the_swarm_loop_charges_sync_answers_to_the_connection_source() {
        // W3-3 (V2-4): the limiter test below passes if the swarm loop
        // hands it no source. `serve_sync` needs a libp2p `ResponseChannel`,
        // which only a live swarm can make, so this reads the three call
        // sites the fix depends on.
        let source = include_str!("p2p.rs");
        let start = source.find("fn handle_swarm_event(").expect("swarm event handler");
        let end = source[start..].find("\nfn serve_sync(").map(|o| start + o).expect("serve_sync");
        let handler = &source[start..end];
        let request = handler.find("request_response::Message::Request { request_id, request, channel } => {").expect("request arm");
        let arm = &handler[request..];
        let arm = &arm[..arm.find("request_response::Message::Response").expect("end of the request arm")];
        assert!(arm.contains("let source = st.inbound_sources.charged_source(&connection_id);"), "{arm}");
        assert!(arm.contains("serve_sync(st, resp_tx.clone(), peer, source, request_id, request, channel);"), "{arm}");
        let timeout = handler.find("if matches!(error, request_response::InboundFailure::Timeout) {").expect("unread answer");
        let arm = &handler[timeout..];
        let arm = &arm[..arm.find("finish_sync_answer(").expect("end of the timeout arm")];
        assert!(arm.contains("st.sync_limiter.note_unread(permit, Instant::now());"), "{arm}");
        let serve = &source[end..];
        let serve = &serve[..serve.find("\n}\n").expect("end of serve_sync")];
        assert!(serve.contains("st.sync_limiter.begin_from(peer, source, Instant::now())"), "serve_sync must admit by source");
    }

    /// P2P-1: the in-flight slot is held until the answer is WRITTEN or has
    /// FAILED, not until it is built. Before this, the swarm loop released
    /// the permit and then handed the answer to libp2p, where it waits for
    /// the peer to read it — so a peer that asked and never read held no
    /// slot while this node held its multi-megabyte answers.
    ///
    /// V2-4: eight identities on one address, each with two answers nobody
    /// reads, hold that address's share and no more: a peer on another
    /// address and a configured peer are still served, and the address is
    /// not answered again while an unread answer is being paid for.
    #[test]
    fn one_source_address_cannot_reserve_every_pending_sync_answer() {
        let mut lim = SyncLimiter::default();
        let t0 = Instant::now();
        let host: IpAddr = "192.0.2.1".parse().unwrap();
        let mut held = Vec::new();
        let mut refused = 0;
        for _ in 0..8 {
            let peer = PeerId::random();
            for _ in 0..MAX_INFLIGHT_SYNC_PER_PEER {
                match lim.begin_from(peer, Some(host), t0) {
                    Ok(permit) => held.push(permit),
                    Err(why) => {
                        assert_eq!(why, SyncRefusal::SourceBacklog);
                        refused += 1;
                    }
                }
            }
        }
        assert_eq!(lim.reserved_bytes(), MAX_PENDING_SYNC_SOURCE_BYTES);
        assert_eq!((held.len(), refused), (4, 12));
        let other = lim.begin_from(PeerId::random(), Some("192.0.2.2".parse().unwrap()), t0)
            .expect("a peer on another address is served");

        // Unconfigured sources together stop short of the ceiling ...
        let mut more = Vec::new();
        for n in 3..=4u8 {
            for _ in 0..2 {
                let peer = PeerId::random();
                for _ in 0..MAX_INFLIGHT_SYNC_PER_PEER {
                    if let Ok(permit) = lim.begin_from(peer, Some(IpAddr::from([192, 0, 2, n])), t0) {
                        more.push(permit);
                    }
                }
            }
        }
        assert_eq!(lim.reserved_bytes(), MAX_PENDING_SYNC_UNCONFIGURED_BYTES);
        assert_eq!(
            lim.begin_from(PeerId::random(), Some("192.0.2.9".parse().unwrap()), t0).err(),
            Some(SyncRefusal::ResponseBacklog)
        );
        // ... and what is left is a configured peer's.
        let configured = lim.begin(PeerId::random(), t0).expect("a configured peer is served");

        // A built answer is charged at its real size, so honest peers near
        // the tip do not hold their address's share.
        assert_eq!(lim.begin_from(PeerId::random(), Some(host), t0).err(), Some(SyncRefusal::SourceBacklog));
        let mut first = held.remove(0);
        lim.settle(&mut first, 4096);
        lim.settle(&mut held[0], 4096);
        held.push(lim.begin_from(PeerId::random(), Some(host), t0).expect("the share is in bytes actually held"));

        // The answer times out unread: the address waits out the cooldown.
        lim.note_unread(&first, t0);
        lim.release(first);
        let peer = PeerId::random();
        assert_eq!(lim.begin_from(peer, Some(host), t0).err(), Some(SyncRefusal::SourceBacklog));
        for permit in held {
            lim.release(permit);
        }
        assert_eq!(lim.begin_from(peer, Some(host), t0 + SYNC_UNREAD_COOLDOWN - Duration::from_millis(1)).err(), Some(SyncRefusal::SourceBacklog));
        let again = lim.begin_from(peer, Some(host), t0 + SYNC_UNREAD_COOLDOWN).expect("served after the cooldown");
        for permit in more.into_iter().chain([other, configured, again]) {
            lim.release(permit);
        }
        assert_eq!(lim.reserved_bytes(), 0);
        assert!(lim.reserved_by_source.is_empty(), "every byte went back to its source");
    }

    /// Driven through the same `hold_sync_permit` / `finish_sync_answer` the
    /// swarm loop calls, keyed by a plain integer because an
    /// `InboundRequestId` cannot be constructed outside libp2p.
    #[test]
    fn sync_permit_is_held_until_the_answer_is_sent_or_fails() {
        let mut lim = SyncLimiter::default();
        let mut awaiting: HashMap<u64, SyncPermit> = HashMap::new();
        let peer = PeerId::random();
        let t0 = Instant::now();

        // Two answers built and handed to libp2p; the peer reads neither.
        for id in 0..MAX_INFLIGHT_SYNC_PER_PEER as u64 {
            let mut permit = lim.begin(peer, t0).expect("under the cap");
            lim.settle(&mut permit, 4 * 1024 * 1024);
            hold_sync_permit(&mut awaiting, &mut lim, id, permit);
        }
        assert_eq!(
            lim.begin(peer, t0).err(),
            Some(SyncRefusal::TooManyInFlight),
            "a built but unwritten answer no longer held its in-flight slot"
        );
        assert_eq!(lim.reserved_bytes(), 2 * 4 * 1024 * 1024);

        // An event for some other request (a refusal's `ResponseSent`, or a
        // failure that raced the build) frees nothing.
        finish_sync_answer(&mut awaiting, &mut lim, &999);
        assert_eq!(lim.begin(peer, t0).err(), Some(SyncRefusal::TooManyInFlight));

        // `ResponseSent` for the first: exactly one slot comes back.
        finish_sync_answer(&mut awaiting, &mut lim, &0);
        let permit = lim.begin(peer, t0).expect("a sent answer must free its slot");
        assert_eq!(lim.begin(peer, t0).err(), Some(SyncRefusal::TooManyInFlight));
        lim.release(permit);

        // A duplicate event for the same request must not free a second slot.
        finish_sync_answer(&mut awaiting, &mut lim, &0);
        let permit = lim.begin(peer, t0).expect("one slot is free");
        assert_eq!(
            lim.begin(peer, t0).err(),
            Some(SyncRefusal::TooManyInFlight),
            "one answer released two slots"
        );
        lim.release(permit);

        // `InboundFailure` (timeout, reset, connection closed) for the second
        // frees the other, and nothing is left behind.
        finish_sync_answer(&mut awaiting, &mut lim, &1);
        assert!(awaiting.is_empty());
        assert_eq!(lim.reserved_bytes(), 0, "a failed answer leaked its reserved bytes");
        let a = lim.begin(peer, t0).expect("both slots are back");
        let b = lim.begin(peer, t0).expect("both slots are back");
        lim.release(a);
        lim.release(b);
    }

    /// P2P-1: no leak when the peer disconnects with an answer unwritten. The
    /// one `forget` runs with the permit still parked; the connection-closed
    /// `InboundFailure` then releases it and that finishes the removal, in
    /// either order of the two events.
    #[test]
    fn sync_permit_awaiting_write_is_not_leaked_by_a_disconnect() {
        for forget_first in [true, false] {
            let mut lim = SyncLimiter::default();
            let mut awaiting: HashMap<u64, SyncPermit> = HashMap::new();
            let peer = PeerId::random();
            let mut permit = lim.begin(peer, Instant::now()).expect("first request");
            lim.settle(&mut permit, 1024);
            hold_sync_permit(&mut awaiting, &mut lim, 7, permit);

            if forget_first {
                lim.forget(&peer);
                assert_eq!(lim.tracked(), 1, "the slot must survive until the answer fails");
                finish_sync_answer(&mut awaiting, &mut lim, &7);
            } else {
                finish_sync_answer(&mut awaiting, &mut lim, &7);
                lim.forget(&peer);
            }
            assert!(awaiting.is_empty());
            assert_eq!(lim.tracked(), 0, "a peer that hung up mid-answer leaked its bucket");
            assert_eq!(lim.reserved_bytes(), 0, "a peer that hung up mid-answer leaked bytes");
        }
    }

    /// P2P-1: the per-peer cap multiplies by the number of identities, so the
    /// answer bytes outstanding are also bounded across ALL peers. Admission
    /// reserves the worst case, so the bound holds before anything is built.
    #[test]
    fn sync_limiter_refuses_past_the_global_response_byte_cap() {
        let mut lim = SyncLimiter::default();
        let t0 = Instant::now();
        let worst_case = (MAX_PENDING_SYNC_RESPONSE_BYTES / MAX_SYNC_FRAME) as usize;
        assert!(worst_case >= MAX_INFLIGHT_SYNC_PER_PEER, "one honest peer must fit");

        // Each from a different peer: no per-peer limit is in play.
        let mut open: Vec<SyncPermit> = (0..worst_case)
            .map(|i| match lim.begin(PeerId::random(), t0) {
                Ok(permit) => permit,
                Err(why) => panic!("answer {i} refused under the byte cap: {why:?}"),
            })
            .collect();
        assert_eq!(lim.reserved_bytes(), MAX_PENDING_SYNC_RESPONSE_BYTES);

        let late = PeerId::random();
        assert_eq!(
            lim.begin(late, t0).err(),
            Some(SyncRefusal::ResponseBacklog),
            "a request was admitted past MAX_PENDING_SYNC_RESPONSE_BYTES"
        );

        // A built answer counts for what it weighs, never for more than the
        // worst case it was admitted against.
        lim.settle(&mut open[0], MAX_SYNC_FRAME * 4);
        assert_eq!(lim.reserved_bytes(), MAX_PENDING_SYNC_RESPONSE_BYTES);
        assert_eq!(lim.begin(late, t0).err(), Some(SyncRefusal::ResponseBacklog));
        lim.settle(&mut open[0], 0);
        let permit = lim.begin(late, t0).expect("an empty answer must free its reservation");
        assert_eq!(lim.begin(PeerId::random(), t0).err(), Some(SyncRefusal::ResponseBacklog));

        // The refusals spent no token: the backlog is not the asker's doing.
        // `late` was refused twice and admitted once, so the rest of its
        // burst is intact.
        lim.release(permit);
        for _ in 1..(SYNC_ANSWER_BURST as usize) {
            let permit = lim.begin(late, t0).expect("a backlog refusal cost the peer its burst");
            lim.release(permit);
        }
        assert_eq!(lim.begin(late, t0).err(), Some(SyncRefusal::RateLimited));

        for permit in open.drain(..) {
            lim.release(permit);
        }
        assert_eq!(lim.reserved_bytes(), 0, "released answers left bytes reserved");
    }

    #[test]
    fn sync_response_bytes_counts_every_envelope() {
        let empty = SyncResponse::Blocks { envelopes: Vec::new() };
        assert_eq!(sync_response_bytes(&empty), 0);
        let page = SyncResponse::Blocks { envelopes: vec![vec![0u8; 1000], vec![0u8; 24]] };
        let header = std::mem::size_of::<Vec<u8>>() as u64;
        assert_eq!(sync_response_bytes(&page), 1024 + 2 * header);
    }

    /// R3 M-7: production calls `forget` exactly ONCE per peer, from
    /// `ConnectionClosed` — there is no second disconnect event to retry a
    /// deferred removal the way the test above does. This is the shape that
    /// actually occurs on the wire: the peer disconnects while its answer is
    /// still being built (one `forget` call, inflight > 0), and only
    /// afterward does the blocking task finish and call `release`. Before the
    /// `disconnect_pending` fix this left the entry in `SyncLimiter::peers`
    /// forever — one leaked bucket per peer that ever disconnected mid-answer,
    /// unbounded over the life of the process under normal identity churn.
    #[test]
    fn sync_limiter_removes_peer_on_release_after_single_forget() {
        let mut lim = SyncLimiter::default();
        let peer = PeerId::random();
        let now = Instant::now();
        let permit = lim.begin(peer, now).expect("first request");
        assert_eq!(lim.tracked(), 1);
        // The ONE disconnect event, while the answer is still in flight.
        lim.forget(&peer);
        assert_eq!(lim.tracked(), 1, "an in-flight answer's slot must survive the disconnect");
        // The blocking task finishes sometime later; nothing calls `forget`
        // again for this peer.
        lim.release(permit);
        assert_eq!(
            lim.tracked(),
            0,
            "release() must finish the removal forget() deferred, or a peer that \
             disconnects mid-answer leaks its bucket forever (R3 M-7)"
        );
    }

    #[test]
    fn sync_exploration_cannot_be_steered_out_by_forged_heights() {
        let peers: Vec<_> = (0..8).map(|_| PeerId::random()).collect();
        let heads: HashMap<_, _> = peers.iter().take(SYNC_FANOUT).map(|p| (*p, u64::MAX)).collect();
        let mut rotation = 0;
        let mut reached = std::collections::HashSet::new();
        let mut first_choices = std::collections::HashSet::new();
        for _ in 0..peers.len() {
            let selected = sync_targets(peers.clone(), &heads, &mut rotation);
            assert_eq!(selected.len(), SYNC_FANOUT);
            first_choices.insert(selected[0]);
            let unique: std::collections::HashSet<_> = selected.iter().copied().collect();
            assert_eq!(unique.len(), selected.len());
            reached.extend(selected);
        }
        assert_eq!(reached.len(), peers.len(), "unclaimed peers must get requests despite maximum forged claims");
        assert_eq!(first_choices.len(), peers.len(), "even one free request slot must rotate independently of claimed height");
        let one = sync_targets(vec![peers[0]], &heads, &mut rotation);
        assert_eq!(one, vec![peers[0]]);
        assert!(sync_targets(Vec::new(), &heads, &mut rotation).is_empty());
    }

    /// A `Loop` with no swarm attached — every field is a plain value or a
    /// channel, so the per-peer bookkeeping (`may_chase_page`, `note_dialed`,
    /// `forget_peer`) is testable without a real libp2p transport.
    fn test_loop() -> Loop {
        let (events, _rx) = std::sync::mpsc::channel();
        Loop {
            outgoing_sync: sync_requests::Requests::default(),
            budget: crate::net::QueueBudget::new(),
            events,
            data_dir: PathBuf::from("/tmp/bloch-p2p-test"),
            head_slot: Arc::new(AtomicU64::new(0)),
            peer_head: HashMap::new(),
            sync_rotation: 0,
            recent_blocks: HashMap::new(),
            recent_blocks_expiry_hint: None,
            chase: HashMap::new(),
            dialed: HashMap::new(),
            dialed_order: VecDeque::new(),
            sync_limiter: SyncLimiter::default(),
            sync_awaiting_write: HashMap::new(),
            topics: Topics {
                blocks: IdentTopic::new(TOPIC_BLOCKS),
                attestations: IdentTopic::new(TOPIC_ATTESTATIONS),
                txs: IdentTopic::new(TOPIC_TXS),
            },
            peers_live: Arc::new(AtomicUsize::new(0)),
            inbound_sources: InboundSources::new(std::iter::empty(), 8, true),
            configured: ConfiguredAddrs::default(),
        }
    }

    /// One source holds only its share of the inbound slots, whatever peer
    /// ids it presents and whichever addresses of its /64 it uses; closing a
    /// connection gives the slot back.
    #[test]
    fn inbound_share_binds_a_source_not_a_peer_id() {
        assert_eq!(inbound_share_per_source(64), 8);
        assert_eq!(inbound_share_per_source(4), 2);
        let addr = |text: &str| text.parse::<Multiaddr>().unwrap();
        let mut sources = InboundSources::new(std::iter::empty(), 16, false);
        let id = ConnectionId::new_unchecked;
        assert!(sources.admit(id(1), &PeerId::random(), &addr("/ip6/2001:db8:1:2::1/tcp/4001"), false));
        assert!(sources.admit(id(2), &PeerId::random(), &addr("/ip6/2001:db8:1:2:ffff::2/tcp/4002"), false));
        assert!(!sources.admit(id(3), &PeerId::random(), &addr("/ip6/2001:db8:1:2:abcd::3/tcp/4003"), false));
        assert!(sources.admit(id(4), &PeerId::random(), &addr("/ip6/2001:db8:1:3::1/tcp/4001"), false));
        assert!(sources.admit(id(5), &PeerId::random(), &addr("/ip4/192.0.2.7/tcp/1"), false));
        assert!(sources.admit(id(6), &PeerId::random(), &addr("/ip6/::ffff:192.0.2.7/tcp/2"), false));
        assert!(!sources.admit(id(7), &PeerId::random(), &addr("/ip4/192.0.2.7/tcp/3"), false));
        // A refused connection holds nothing, so closing it releases nothing.
        sources.release(&id(7));
        assert!(!sources.admit(id(8), &PeerId::random(), &addr("/ip4/192.0.2.7/tcp/4"), false));
        sources.release(&id(5));
        assert!(sources.admit(id(9), &PeerId::random(), &addr("/ip4/192.0.2.7/tcp/5"), false));
        sources.release(&id(1));
        sources.release(&id(2));
        sources.release(&id(4));
        sources.release(&id(6));
        sources.release(&id(9));
        assert!(sources.held.is_empty() && sources.by_connection.is_empty());
    }

    /// Operator-configured peers are recognised by address, by the peer id
    /// in their multiaddr, or by having been dialled, and are never refused
    /// nor charged; behind a proxy the share is off altogether.
    #[test]
    fn inbound_share_exempts_configured_peers_and_proxied_nodes() {
        let addr = |text: &str| text.parse::<Multiaddr>().unwrap();
        let known = PeerId::random();
        let configured = [
            addr("/ip4/198.51.100.9/tcp/16400"),
            addr(&format!("/dns4/validator.example/tcp/16400/p2p/{known}")),
        ];
        let mut sources = InboundSources::new(configured.iter(), 16, false);
        let id = ConnectionId::new_unchecked;
        for n in 0..10 {
            assert!(sources.admit(id(n), &PeerId::random(), &addr("/ip4/198.51.100.9/tcp/1"), false));
            assert!(sources.admit(id(100 + n), &known, &addr("/ip4/203.0.113.1/tcp/1"), false));
            assert!(sources.admit(id(200 + n), &PeerId::random(), &addr("/ip4/203.0.113.2/tcp/1"), true));
        }
        assert!(sources.held.is_empty(), "configured peers do not use up a share");
        // The same address is still limited for everyone else.
        assert!(sources.admit(id(300), &PeerId::random(), &addr("/ip4/203.0.113.1/tcp/1"), false));
        assert!(sources.admit(id(301), &PeerId::random(), &addr("/ip4/203.0.113.1/tcp/1"), false));
        assert!(!sources.admit(id(302), &PeerId::random(), &addr("/ip4/203.0.113.1/tcp/1"), false));

        let mut proxied = InboundSources::new(std::iter::empty(), 16, true);
        for n in 0..40 {
            assert!(proxied.admit(id(n), &PeerId::random(), &addr("/ip4/10.0.0.1/tcp/1"), false));
        }
    }

    #[test]
    fn connection_log_suppression_never_suppresses_disconnect_state_work() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _enter = runtime.enter();
        let key = identity::Keypair::generate_ed25519();
        let cfg = Config { listen: Vec::new(), peers: Vec::new(), data_dir: PathBuf::new(), max_peers: 8, behind_proxy: true, genesis_time_ms: 0, slot_ms: 1_000 };
        let (mut swarm, _) = build_swarm(&key, &cfg).unwrap();
        let mut state = test_loop();
        let peer = PeerId::random();
        let waiting = PeerId::random();
        let address: Multiaddr = "/ip4/127.0.0.1/tcp/19444".parse().unwrap();

        state.peers_live.store(1, Ordering::Release);
        state.peer_head.insert(peer, 99);
        state.note_dialed(address.clone(), peer);
        let permit = state.sync_limiter.begin(peer, Instant::now()).unwrap();
        state.sync_limiter.release(permit);
        let active = swarm.behaviour_mut().sync.send_request(
            &peer,
            SyncRequest::GetBlocks { after_slot: 0, limit: MAX_SYNC_BLOCKS as u32 },
        );
        assert!(state.outgoing_sync.start(peer, || active));
        assert!(state.outgoing_sync.enqueue(waiting, 7));

        // Saturate the production connection diagnostic immediately before
        // the close event. Other parallel tests may have consumed some burst,
        // so pin the invariant rather than assuming a fresh global window:
        // at most BURST callbacks run, and every remaining call is counted.
        let callbacks = std::cell::Cell::new(0u64);
        let suppressed_before = crate::net::rejection_log::suppressed_total();
        for _ in 0..100 {
            connection_diagnostic(|| callbacks.set(callbacks.get().saturating_add(1)));
        }
        let suppressed_after = crate::net::rejection_log::suppressed_total();
        assert!(callbacks.get() <= 8, "the connection burst must remain bounded");
        assert!(
            suppressed_after.saturating_sub(suppressed_before)
                >= 100u64.saturating_sub(callbacks.get()),
            "every callback denied by this burst must increment the shared suppression metric",
        );

        let (resp_tx, _resp_rx) = tokio::sync::mpsc::unbounded_channel();
        let suppressed_before_close = crate::net::rejection_log::suppressed_total();
        assert!(handle_swarm_event(
            &mut swarm,
            &mut state,
            &resp_tx,
            SwarmEvent::ConnectionClosed {
                peer_id: peer,
                connection_id: libp2p::swarm::ConnectionId::new_unchecked(1),
                endpoint: libp2p::core::ConnectedPoint::Listener {
                    local_addr: address.clone(),
                    send_back_addr: address,
                },
                num_established: 0,
                cause: None,
            },
        ));
        let suppressed_after_close = crate::net::rejection_log::suppressed_total();
        assert!(
            suppressed_after_close.saturating_sub(suppressed_before_close) >= 1,
            "the synthetic close must hit the saturated diagnostic window",
        );

        assert_eq!(state.peers_live.load(Ordering::Acquire), 0);
        assert!(!state.peer_head.contains_key(&peer));
        assert!(!state.dialed.values().any(|remembered| *remembered == peer));
        assert_eq!(state.sync_limiter.tracked(), 0);
        assert!(!state.outgoing_sync.contains(&peer));
        assert!(state.outgoing_sync.contains(&waiting),
            "disconnect cleanup must still pump the next queued sync request while logging is suppressed");
    }

    #[test]
    fn sync_height_hint_requires_engine_acceptance_and_is_monotonic() {
        let mut state = test_loop();
        let peer = PeerId::random();

        state.note_block_verdict(peer, u64::MAX, Verdict::Ignore);
        state.note_block_verdict(peer, u64::MAX, Verdict::Reject);
        assert!(
            !state.peer_head.contains_key(&peer),
            "decoded or rejected headers must not steer sync selection",
        );

        state.note_block_verdict(peer, 41, Verdict::Accept);
        assert_eq!(state.peer_head.get(&peer), Some(&41));
        state.note_block_verdict(peer, 7, Verdict::Accept);
        assert_eq!(
            state.peer_head.get(&peer),
            Some(&41),
            "an older admitted block must not lower the peer's hint",
        );
        state.forget_peer(&peer);
        assert!(
            !state.peer_head.contains_key(&peer),
            "disconnect must remove a judged height hint",
        );
    }

    #[test]
    fn directed_sync_origin_reports_every_engine_verdict() {
        let (cmd, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let handle = Handle {
            cmd,
            peer_id: PeerId::random(),
            peers_live: Arc::new(AtomicUsize::new(0)),
            listen_addrs: Vec::new(),
        };
        let source = PeerId::random();
        let origin = Origin::sync_block(source, 99, false);

        for expected in [Verdict::Accept, Verdict::Ignore, Verdict::Reject] {
            handle.report(&origin, expected);
            match rx.try_recv().expect("directed-sync verdict was dropped") {
                Command::Report(reported, actual) => {
                    assert_eq!(actual, expected);
                    assert_eq!(reported.block_hint, Some((source, 99)));
                    assert!(reported.inner.is_none());
                }
                Command::Broadcast(_)
                | Command::BroadcastBlock(_)
                | Command::BroadcastTransaction(_) => {
                    panic!("verdict became a broadcast")
                }
            }
        }
    }

    #[test]
    fn prepared_transaction_command_moves_same_payload_allocation() {
        let (cmd, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let handle = Handle {
            cmd,
            peer_id: PeerId::random(),
            peers_live: Arc::new(AtomicUsize::new(0)),
            listen_addrs: Vec::new(),
        };
        let payload = vec![0x5C; 1 << 20];
        let prepared = crate::net::PreparedTransactionBroadcast::new(&payload);
        let original_ptr = prepared.payload().as_ptr();
        let original_len = prepared.payload().len();

        handle.broadcast_transaction(prepared);
        let Command::BroadcastTransaction(received) =
            rx.try_recv().expect("prepared transaction command was dropped")
        else {
            panic!("prepared transaction changed command variant");
        };
        let moved = received.into_payload();
        assert_eq!(moved.as_ptr(), original_ptr, "command recopied transaction");
        assert_eq!(moved.len(), original_len);
    }

    #[test]
    fn prepared_block_id_suppresses_without_decode_and_generic_fallback_is_unchanged() {
        let mut state = test_loop();
        let prepared = envelope(71);
        let prepared_id = *prepared.block_id().as_bytes();
        let deliberately_undecodable = [0xFF];

        assert!(outbound_block_is_fresh(
            &mut state,
            &deliberately_undecodable,
            Some(prepared_id),
        ));
        assert!(!outbound_block_is_fresh(
            &mut state,
            &deliberately_undecodable,
            Some(prepared_id),
        ));

        let fallback = envelope(72);
        let fallback_id = *fallback.block_id().as_bytes();
        let fallback_payload = crate::codec::encode_envelope(&fallback);
        assert!(outbound_block_is_fresh(&mut state, &fallback_payload, None));
        assert!(!outbound_block_is_fresh(&mut state, &fallback_payload, None));
        assert!(state.recent_blocks.contains_key(&fallback_id));

        let remembered = state.recent_blocks.len();
        assert!(outbound_block_is_fresh(&mut state, &[0xFF], None));
        assert_eq!(state.recent_blocks.len(), remembered,
            "a malformed generic frame remains publishable without inventing a suppression id");
    }

    #[test]
    fn prepared_block_payload_moves_same_allocation_and_suppresses_duplicate() {
        let mut state = test_loop();
        let env = envelope(73);
        let id = *env.block_id().as_bytes();
        let payload = crate::codec::encode_envelope(&env);
        let original_ptr = payload.as_ptr();
        let original_len = payload.len();
        let original_capacity = payload.capacity();

        let moved = prepared_block_payload_if_fresh(&mut state, payload, id)
            .expect("fresh prepared block");
        assert_eq!(moved.as_ptr(), original_ptr, "typed handoff recopied payload");
        assert_eq!(moved.len(), original_len);
        assert_eq!(moved.capacity(), original_capacity);

        let duplicate = crate::codec::encode_envelope(&env);
        assert!(prepared_block_payload_if_fresh(&mut state, duplicate, id).is_none());
    }

    #[test]
    fn recent_block_expiry_hint_skips_early_scans_and_preserves_refresh() {
        RECENT_BLOCK_EXPIRY_SCANS.with(|scans| scans.set(0));
        let mut state = test_loop();
        let start = Instant::now();

        for byte in 0..100u8 {
            let mut id = [0u8; 32];
            id[0] = byte;
            assert!(state.note_block_at(id, start));
        }
        assert_eq!(
            RECENT_BLOCK_EXPIRY_SCANS.with(std::cell::Cell::get),
            0,
            "nothing can expire before the shared TTL boundary",
        );
        assert_eq!(state.recent_blocks_expiry_hint, Some(start));

        let boundary = start + REGOSSIP_SUPPRESS_TTL;
        let mut boundary_id = [0u8; 32];
        boundary_id[0] = 200;
        assert!(state.note_block_at(boundary_id, boundary));
        assert_eq!(RECENT_BLOCK_EXPIRY_SCANS.with(std::cell::Cell::get), 1);
        assert_eq!(state.recent_blocks.len(), 1);
        assert!(state.recent_blocks.contains_key(&boundary_id));
        assert_eq!(state.recent_blocks_expiry_hint, Some(boundary));

        // Refreshing the sole ID keeps duplicate suppression but deliberately
        // leaves the lower-bound hint early. Reaching that stale boundary can
        // only cause one safe scan; the refreshed ID remains suppressed until
        // its own exact equality boundary.
        RECENT_BLOCK_EXPIRY_SCANS.with(|scans| scans.set(0));
        let mut refreshed = test_loop();
        let original = [7u8; 32];
        assert!(refreshed.note_block_at(original, start));
        let refreshed_at = start + Duration::from_secs(1);
        assert!(!refreshed.note_block_at(original, refreshed_at));
        assert_eq!(refreshed.recent_blocks_expiry_hint, Some(start));

        let stale_boundary = start + REGOSSIP_SUPPRESS_TTL;
        assert!(refreshed.note_block_at([8u8; 32], stale_boundary));
        assert_eq!(RECENT_BLOCK_EXPIRY_SCANS.with(std::cell::Cell::get), 1);
        assert!(refreshed.recent_blocks.contains_key(&original));
        assert_eq!(refreshed.recent_blocks_expiry_hint, Some(refreshed_at));

        let real_boundary = refreshed_at + REGOSSIP_SUPPRESS_TTL;
        assert!(refreshed.note_block_at([9u8; 32], real_boundary));
        assert_eq!(RECENT_BLOCK_EXPIRY_SCANS.with(std::cell::Cell::get), 2);
        assert!(!refreshed.recent_blocks.contains_key(&original));
        assert!(refreshed.recent_blocks.contains_key(&[8u8; 32]));
        assert!(refreshed.recent_blocks.contains_key(&[9u8; 32]));
        assert_eq!(refreshed.recent_blocks_expiry_hint, Some(stale_boundary));
    }

    #[test]
    fn recent_block_cache_count_cap_is_drop_new_and_reopens_at_expiry() {
        let mut state = test_loop();
        let start = Instant::now();
        for n in 0..RECENT_BLOCKS_MAX as u64 {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&n.to_le_bytes());
            assert!(state.note_block_at(id, start));
        }
        assert_eq!(state.recent_blocks.len(), RECENT_BLOCKS_MAX);
        assert_eq!(state.recent_blocks_expiry_hint, Some(start));

        let overflow = [0xFF; 32];
        assert!(
            state.note_block_at(overflow, start + Duration::from_secs(1)),
            "an unremembered ID remains fresh at the local suppression boundary",
        );
        assert_eq!(state.recent_blocks.len(), RECENT_BLOCKS_MAX);
        assert!(!state.recent_blocks.contains_key(&overflow));

        let mut retained = [0u8; 32];
        retained[..8].copy_from_slice(&1u64.to_le_bytes());
        let refreshed_at = start + Duration::from_secs(1);
        assert!(
            !state.note_block_at(retained, refreshed_at),
            "an existing ID refreshes and remains suppressed even at capacity",
        );
        assert_eq!(state.recent_blocks.len(), RECENT_BLOCKS_MAX);
        assert_eq!(state.recent_blocks.get(&retained), Some(&refreshed_at));

        let boundary = start + REGOSSIP_SUPPRESS_TTL;
        let reopened = [0xFE; 32];
        assert!(state.note_block_at(reopened, boundary));
        assert_eq!(
            state.recent_blocks.len(),
            2,
            "expired entries leave while the refreshed survivor and newcomer remain",
        );
        assert!(state.recent_blocks.contains_key(&retained));
        assert!(state.recent_blocks.contains_key(&reopened));
        assert_eq!(state.recent_blocks_expiry_hint, Some(refreshed_at));
    }

    #[test]
    fn outbound_sync_swarm_response_failure_and_disconnect_release_reservations() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _enter = runtime.enter();
        let key = identity::Keypair::generate_ed25519();
        let cfg = Config { listen: Vec::new(), peers: Vec::new(), data_dir: PathBuf::new(), max_peers: 8, behind_proxy: true, genesis_time_ms: 0, slot_ms: 1_000 };
        let (mut swarm, _) = build_swarm(&key, &cfg).unwrap();
        let mut st = test_loop();
        let peer = PeerId::random();
        let (resp_tx, _resp_rx) = tokio::sync::mpsc::unbounded_channel();
        let connection_id = libp2p::swarm::ConnectionId::new_unchecked(1);
        let issue = |st: &mut Loop, swarm: &mut Swarm| {
            let mut id = None;
            assert!(st.outgoing_sync.start(peer, || {
                let request = swarm.behaviour_mut().sync.send_request(&peer,
                    SyncRequest::GetBlocks { after_slot: 0, limit: MAX_SYNC_BLOCKS as u32 });
                id = Some(request);
                request
            }));
            id.unwrap()
        };
        let failed = issue(&mut st, &mut swarm);
        assert!(handle_swarm_event(&mut swarm, &mut st, &resp_tx,
            SwarmEvent::Behaviour(G4BehaviourEvent::Sync(request_response::Event::OutboundFailure {
                peer, connection_id, request_id: failed, error: request_response::OutboundFailure::Timeout,
            }))));
        assert!(!st.outgoing_sync.contains(&peer));
        let completed = issue(&mut st, &mut swarm);
        assert!(handle_swarm_event(&mut swarm, &mut st, &resp_tx,
            SwarmEvent::Behaviour(G4BehaviourEvent::Sync(request_response::Event::Message {
                peer, connection_id, message: request_response::Message::Response {
                    request_id: completed, response: SyncResponse::Blocks { envelopes: Vec::new() },
                },
            }))));
        assert!(!st.outgoing_sync.contains(&peer));
        let disconnected = issue(&mut st, &mut swarm);
        st.forget_peer(&peer);
        assert!(!st.outgoing_sync.contains(&peer));
        issue(&mut st, &mut swarm);
        assert!(handle_swarm_event(&mut swarm, &mut st, &resp_tx,
            SwarmEvent::Behaviour(G4BehaviourEvent::Sync(request_response::Event::OutboundFailure {
                peer, connection_id, request_id: disconnected, error: request_response::OutboundFailure::ConnectionClosed,
            }))));
        assert!(st.outgoing_sync.contains(&peer), "a late failure must not release the new request");
    }

    #[test]
    fn source_admission_bounds_the_first_channel_and_preserves_other_peer_capacity() {
        let mut st = test_loop();
        let (tx, rx) = std::sync::mpsc::channel();
        st.events = tx;
        let flooder = PeerId::random();
        let honest = PeerId::random();
        let event = || NetEvent::Transaction(
            bloch_pos_committee::transition::PosTransaction::Exit { validator: 0 },
            Origin::none(),
        );
        let mut admitted = 0;
        while st.emit(event(), flooder) == Some(true) { admitted += 1; }
        assert_eq!(admitted, 128, "transaction count quota must retain half the per-peer slots");
        assert_eq!(st.emit(event(), honest), Some(true));
        drop(rx.recv().unwrap());
        assert_eq!(st.emit(event(), flooder), Some(true));
        drop(rx);
        assert_eq!(st.emit(event(), flooder), Some(false));
        let (tx, _rx) = std::sync::mpsc::channel();
        st.events = tx;
        assert_eq!(st.emit(event(), flooder), Some(true));
    }

    /// Gossip admission is charged from the bounded frame length before its
    /// decoder runs. A malformed frame has no event to carry the guard, so
    /// dropping that guard must restore capacity; a valid decoded event that
    /// does carry it must not be charged a second time by `Loop::emit`.
    #[test]
    fn predecode_peer_admission_releases_failures_and_is_not_charged_twice() {
        let mut st = test_loop();
        let (events, rx) = std::sync::mpsc::channel();
        st.events = events;
        st.budget = Arc::new(crate::net::QueueBudget::with_caps(2, 1_024));
        let peer = PeerId::random();
        let class = crate::net::EventClass::Transaction;

        let malformed = st
            .budget
            .reserve_peer_frame(class, 1, peer.to_bytes())
            .expect("first bounded frame is admitted before decode");
        assert!(
            st.budget.reserve_peer_frame(class, 1, peer.to_bytes()).is_none(),
            "the predecode reservation must consume the one transaction slot",
        );
        drop(malformed);

        let guard = st
            .budget
            .reserve_peer_frame(class, 1, peer.to_bytes())
            .expect("failed decode released its predecode reservation");
        let event = NetEvent::Transaction(
            bloch_pos_committee::transition::PosTransaction::Exit { validator: 0 },
            Origin {
                inner: None,
                block_hint: None,
                reservation: Some(guard),
                directed_block: false,
                configured_peer: false,
                mesh_connection: None,
            },
        );
        assert_eq!(
            st.emit(event, peer),
            Some(true),
            "an event carrying the predecode guard must bypass a duplicate source charge",
        );
        drop(rx.recv().expect("pre-reserved event reached the first channel"));
    }

    /// Directed sync has the same predecode admission property as gossip.
    /// A saturated peer must not buy an envelope decode, malformed input must
    /// release its tentative charge, and a valid event must carry that charge
    /// through the engine channel instead of taking it twice.
    #[test]
    fn sync_envelopes_reserve_before_decode_and_release_every_exit() {
        let mut st = test_loop();
        let (events, rx) = std::sync::mpsc::channel();
        st.events = events;
        st.budget = Arc::new(crate::net::QueueBudget::with_caps(1, 1 << 20));
        let peer = PeerId::random();
        let class = crate::net::EventClass::Block;

        let held = st
            .budget
            .reserve_peer_frame(class, 1, peer.to_bytes())
            .expect("first block allowance");
        assert!(matches!(
            admit_sync_envelope(&st, peer, &[0xff]),
            SyncEnvelopeAdmission::Saturated
        ));
        drop(held);

        assert!(matches!(
            admit_sync_envelope(&st, peer, &[0xff]),
            SyncEnvelopeAdmission::Malformed(_)
        ));
        let bytes = crate::codec::encode_envelope(&envelope(73));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(matches!(
            admit_sync_envelope(&st, peer, &trailing),
            SyncEnvelopeAdmission::Malformed(_)
        ));
        assert!(matches!(
            admit_sync_envelope(&st, peer, &bytes),
            SyncEnvelopeAdmission::Admitted { slot: 73, engine_alive: true }
        ));
        assert!(matches!(
            admit_sync_envelope(&st, peer, &[0xff]),
            SyncEnvelopeAdmission::Saturated
        ));

        let event = rx.recv().expect("pre-reserved sync block reached engine");
        assert!(matches!(event, NetEvent::Block(_, _)));
        drop(event);
        assert!(matches!(
            admit_sync_envelope(&st, peer, &[0xff]),
            SyncEnvelopeAdmission::Malformed(_)
        ));
    }

    /// A sync answer is directed whoever sent it, and it is a configured
    /// peer's block only while the peer that answered is one this node
    /// dialled. The two statements are separate: the first chooses the
    /// verification allowance, the second whose block it is.
    #[test]
    fn a_sync_answer_is_a_configured_peers_block_only_from_a_dialled_peer() {
        let mut st = test_loop();
        let (events, rx) = std::sync::mpsc::channel();
        st.events = events;
        let stranger = PeerId::random();
        let configured = PeerId::random();
        let bytes = crate::codec::encode_envelope(&envelope(73));
        let origin_of = |st: &Loop, peer: PeerId| {
            assert!(matches!(
                admit_sync_envelope(st, peer, &bytes),
                SyncEnvelopeAdmission::Admitted { slot: 73, engine_alive: true }
            ));
            match rx.recv().expect("the sync block reached the engine") {
                NetEvent::Block(_, origin) => origin,
                _ => panic!("block event"),
            }
        };

        let before_any_dial = origin_of(&st, configured);
        assert!(before_any_dial.directed_block() && !before_any_dial.configured_peer());
        st.note_dialed("/ip4/127.0.0.1/tcp/30101".parse().unwrap(), configured);

        let from_stranger = origin_of(&st, stranger);
        assert!(from_stranger.directed_block(), "an answer to this node's request draws on the directed allowance");
        assert!(!from_stranger.configured_peer(), "and is not a configured peer's block");
        let from_configured = origin_of(&st, configured);
        assert!(from_configured.directed_block() && from_configured.configured_peer());

        // The record goes with the peer's last connection.
        st.forget_peer(&configured);
        let after = origin_of(&st, configured);
        assert!(after.directed_block() && !after.configured_peer());
    }

    /// A dialled connection makes its peer a configured one only when the
    /// dial was to an address the operator configured. The swarm also dials
    /// on a behaviour's behalf, at an address the peer advertised itself;
    /// such a connection is established like any other and leaves no
    /// record, so its peer has no configured peer's place, no exemption
    /// from the inbound share and no redial entry.
    #[test]
    fn only_a_dial_to_a_configured_address_makes_a_configured_peer() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _enter = runtime.enter();
        let key = identity::Keypair::generate_ed25519();
        let named = PeerId::random();
        let by_address: Multiaddr = "/ip4/192.0.2.10/tcp/30101".parse().unwrap();
        let by_id: Multiaddr = format!("/ip4/192.0.2.11/tcp/30101/p2p/{named}").parse().unwrap();
        let own: Multiaddr = "/ip4/192.0.2.1/tcp/30101".parse().unwrap();
        let (listen, peers) = (vec![own.clone()], vec![by_address.clone(), by_id.clone(), own.clone()]);
        let cfg = Config { listen: Vec::new(), peers: Vec::new(), data_dir: PathBuf::new(), max_peers: 8, behind_proxy: true, genesis_time_ms: 0, slot_ms: 1_000 };
        let (mut swarm, _) = build_swarm(&key, &cfg).unwrap();
        let mut st = test_loop();
        // As `run_swarm` builds it: the entries this node dials.
        st.configured = ConfiguredAddrs::new(peers.iter().filter(|a| !listen.contains(a)));
        let (resp_tx, _resp_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut connections = 0usize;
        let mut dialled = |st: &mut Loop, peer: PeerId, address: &Multiaddr| {
            connections += 1;
            assert!(handle_swarm_event(
                &mut swarm,
                st,
                &resp_tx,
                SwarmEvent::ConnectionEstablished {
                    peer_id: peer,
                    connection_id: ConnectionId::new_unchecked(connections),
                    endpoint: libp2p::core::ConnectedPoint::Dialer {
                        address: address.clone(),
                        role_override: libp2p::core::Endpoint::Dialer,
                        port_use: libp2p::core::transport::PortUse::Reuse,
                    },
                    // Not the peer's first connection: no sync request is made.
                    num_established: std::num::NonZeroU32::new(2).unwrap(),
                    concurrent_dial_errors: None,
                    established_in: Duration::ZERO,
                },
            ));
        };

        // A peer reached at an address it advertised itself.
        let stranger = PeerId::random();
        let advertised: Multiaddr = "/ip4/198.51.100.7/tcp/4001".parse().unwrap();
        dialled(&mut st, stranger, &advertised);
        dialled(&mut st, stranger, &format!("{advertised}/p2p/{stranger}").parse().unwrap());
        assert!(!st.is_configured_peer(&stranger), "a dial to an address nobody configured makes no configured peer");
        assert!(st.dialed.is_empty() && st.dialed_order.is_empty(), "and leaves no record");
        // This node's own listen address is not an entry it dials.
        dialled(&mut st, stranger, &own);
        assert!(!st.is_configured_peer(&stranger));

        // An entry without a peer id: whoever answers at that address, with
        // or without the `/p2p/<id>` part the swarm appends once it knows it.
        let answering = PeerId::random();
        dialled(&mut st, answering, &by_address);
        assert!(st.is_configured_peer(&answering));
        assert_eq!(st.dialed.get(&by_address), Some(&answering), "the redial tick finds it under the configured address");
        let again = PeerId::random();
        dialled(&mut st, again, &format!("{by_address}/p2p/{again}").parse().unwrap());
        assert!(st.is_configured_peer(&again));
        // Another port of the same host is another address.
        let neighbour = PeerId::random();
        dialled(&mut st, neighbour, &"/ip4/192.0.2.10/tcp/30102".parse().unwrap());
        assert!(!st.is_configured_peer(&neighbour));

        // An entry with a peer id: that peer, at whichever address it was
        // reached; and nobody else at the entry's address.
        dialled(&mut st, named, &advertised);
        assert!(st.is_configured_peer(&named), "the operator named this peer");
        let other = PeerId::random();
        dialled(&mut st, other, &without_peer_id(&by_id));
        assert!(!st.is_configured_peer(&other), "the entry names another peer");

        // The record still goes with the peer's last connection.
        st.forget_peer(&answering);
        assert!(!st.is_configured_peer(&answering));

        // One site records a dial, and it asks first.
        let source = include_str!("p2p.rs");
        let record = [".note_", "dialed(address.clone(), peer_id)"].concat();
        assert_eq!(source.matches(record.as_str()).count(), 1, "one site records a dialled connection");
        let guarded =
            ["if st.configured.names(address, &peer_id) {\n                    st", record.as_str()].concat();
        assert_eq!(source.matches(guarded.as_str()).count(), 1, "and only under the check");
        let built = ["configured: ConfiguredAddrs::new(cfg.peers.iter().filter(|a| !cfg.listen.", "contains(a))),"].concat();
        assert_eq!(source.matches(built.as_str()).count(), 1, "from the entries this node dials");
    }

    /// A gossiped block is directed, and a configured peer's block, only
    /// when the peer that forwarded it is one this node dialled; and both
    /// roads read that from the record of dialled peers.
    #[test]
    fn a_gossiped_block_is_a_configured_peers_block_only_from_a_dialled_peer() {
        let peer = PeerId::random();
        let message = MessageId::new(b"block");
        let plain = Origin::gossip_block(message.clone(), peer, 7, false);
        assert!(!plain.directed_block() && !plain.configured_peer());
        let configured = Origin::gossip_block(message, peer, 7, true);
        assert!(configured.directed_block() && configured.configured_peer());
        assert_eq!(configured.block_hint, Some((peer, 7)));
        assert!(configured.inner.is_some(), "it is still answered to gossipsub");
        assert!(!Origin::none().configured_peer() && !Origin::default().configured_peer());
        let mut marked = Origin::none();
        marked.mark_directed_block();
        assert!(marked.directed_block() && !marked.configured_peer(), "directed alone states nothing about the peer");

        let source = include_str!("p2p.rs");
        let gossip_site =
            ["Origin::gossip_block(message_id.clone(), source, slot, ", "st.is_configured_peer(&source))"].concat();
        let sync_site = ["Origin::sync_block(peer, slot, ", "st.is_configured_peer(&peer))"].concat();
        assert_eq!(source.matches(gossip_site.as_str()).count(), 1);
        assert_eq!(source.matches(sync_site.as_str()).count(), 1);
        let literal = ["configured_peer: ", "true"].concat();
        assert_eq!(source.matches(literal.as_str()).count(), 0, "no origin is a configured peer's by a literal");
    }

    /// R1 A3-M3: the sync-chase budget is PER PEER. A peer that never lets
    /// this node's head advance exhausts its own [`MAX_PAGES_WITHOUT_PROGRESS`]
    /// budget and is refused further chases — while a second, honest peer
    /// (whose pages DO advance the head) is completely unaffected. Before the
    /// fix both peers shared one pair of counters, so the stalling peer alone
    /// could zero out the budget every peer drew from.
    #[test]
    fn may_chase_page_budget_is_per_peer_not_shared() {
        let mut st = test_loop();
        let stalling = PeerId::random();
        let honest = PeerId::random();
        // The applied head never moves (stays 0), so `stalling` burns its
        // entire budget without ever resetting the counter.
        for _ in 0..MAX_PAGES_WITHOUT_PROGRESS {
            assert!(st.may_chase_page(stalling), "budget spent before the cap");
        }
        assert!(
            !st.may_chase_page(stalling),
            "stalling peer must be refused past MAX_PAGES_WITHOUT_PROGRESS"
        );
        // The honest peer's very next chase — right after the stalling peer
        // hit its cap — must still be granted. Under the old, SHARED counter
        // this would already read false.
        assert!(
            st.may_chase_page(honest),
            "one stalling peer must not be able to exhaust another peer's budget"
        );
        // `honest` being granted a chase must not, by itself, lift the
        // stalling peer's refusal — the applied head (shared, global) has
        // not moved, so nothing legitimately earned it a fresh budget. This
        // is the entry point a shared counter would have gotten wrong: one
        // peer's mere ACTIVITY resetting another's exhausted counter.
        assert!(
            !st.may_chase_page(stalling),
            "another peer being granted a chase must not lift this peer's refusal"
        );
        // Only genuine progress on the applied head — which is shared, by
        // construction: it is this node's own state, not a peer's claim —
        // legitimately grants every peer a fresh look. That is intended
        // (a real backfill must not stay punished forever) and distinct from
        // the bug above: it takes an actual advance of `head_slot`, not
        // merely another peer being served.
        st.head_slot.store(1, Ordering::Relaxed);
        assert!(
            st.may_chase_page(stalling),
            "a genuine advance of the applied head must reset every peer's budget"
        );
    }

    /// R1 A3-M3, continued: `forget_peer` evicts the per-peer chase budget on
    /// disconnect, so a churning identity does not grow `Loop::chase` without
    /// bound and a peer cannot dodge its own refusal by reconnecting under the
    /// SAME id (a fresh entry only appears for a genuinely new `PeerId`).
    #[test]
    fn forget_peer_evicts_chase_entry() {
        let mut st = test_loop();
        let peer = PeerId::random();
        st.may_chase_page(peer);
        assert!(st.chase.contains_key(&peer));
        st.forget_peer(&peer);
        assert!(!st.chase.contains_key(&peer), "disconnect must evict the chase budget");
    }

    /// R1 A3-M5: `Loop::dialed` is bounded to [`MAX_DIALED_ADDRS`] distinct
    /// addresses, FIFO-evicted — identify's `listen_addrs` are peer-supplied,
    /// so without a bound one peer advertising unlimited addresses grows this
    /// map for the life of the process.
    #[test]
    fn dialed_is_bounded_fifo() {
        let mut st = test_loop();
        let peer = PeerId::random();
        for i in 0..MAX_DIALED_ADDRS + 10 {
            let addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/{}", 20_000 + i).parse().unwrap();
            st.note_dialed(addr, peer);
        }
        assert_eq!(
            st.dialed.len(),
            MAX_DIALED_ADDRS,
            "the map must never exceed MAX_DIALED_ADDRS regardless of how many addresses arrive"
        );
        assert_eq!(st.dialed.len(), st.dialed_order.len(), "the two must stay in lockstep");
        // The FIRST ten addresses were evicted to make room for the rest.
        let evicted: Multiaddr = "/ip4/127.0.0.1/tcp/20000".parse().unwrap();
        assert!(!st.dialed.contains_key(&evicted), "oldest address must be evicted, not newest");
    }

    /// R1 A3-M5, continued: a peer's addresses are dropped the moment its
    /// last connection closes — the map does not wait for the FIFO bound to
    /// clear a peer that is already gone.
    #[test]
    fn forget_peer_evicts_dialed_addresses() {
        let mut st = test_loop();
        let peer = PeerId::random();
        let other = PeerId::random();
        let addr_a: Multiaddr = "/ip4/127.0.0.1/tcp/30001".parse().unwrap();
        let addr_b: Multiaddr = "/ip4/127.0.0.1/tcp/30002".parse().unwrap();
        let addr_other: Multiaddr = "/ip4/127.0.0.1/tcp/30003".parse().unwrap();
        st.note_dialed(addr_a.clone(), peer);
        st.note_dialed(addr_b.clone(), peer);
        st.note_dialed(addr_other.clone(), other);
        assert_eq!(st.dialed.len(), 3);
        st.forget_peer(&peer);
        assert!(!st.dialed.contains_key(&addr_a), "peer's address must be dropped");
        assert!(!st.dialed.contains_key(&addr_b), "peer's address must be dropped");
        assert!(st.dialed.contains_key(&addr_other), "another peer's address must survive");
        assert_eq!(
            st.dialed.len(),
            st.dialed_order.len(),
            "the FIFO queue must stay in lockstep with the map after a per-peer eviction"
        );
    }

    /// **THE end-to-end regression test for H5**, over the serving path a
    /// hostile peer actually drives: admission, then the log.
    ///
    /// `GetBlocks { after_slot: u64::MAX }` is eight bytes on the wire and
    /// selects nothing. In a loop, against a node with a chain, it used to buy
    /// one full walk of the block log per request — on up to
    /// [`MAX_CONCURRENT_SYNC_STREAMS`] substreams, each one a `spawn_blocking`
    /// task — because the size caps on an ANSWER never bounded the NUMBER of
    /// answers, and the scan started at byte zero every time.
    ///
    /// Two independent claims, and both are counted rather than timed (a
    /// timing on a shared box cannot separate "we stopped scanning" from "the
    /// box was quieter"):
    ///
    /// 1. **The flood is bounded.** 1,000 requests at one instant get
    ///    [`SYNC_ANSWER_BURST`] answers, not 1,000. The other 968 never reach
    ///    [`read_sync_page`] — which is not a matter of discipline: the permit
    ///    it takes has no constructor but [`SyncLimiter::begin`].
    /// 2. **Even an admitted one is not an amplifier.** Across the whole
    ///    flood, the frames whose header the store parsed is ZERO: the index
    ///    answers "nothing is past the tip" without opening the log.
    ///
    /// It cannot pass vacuously: the same store, asked an honest question,
    /// still serves a full page.
    #[test]
    fn a_hostile_get_blocks_flood_is_bounded_and_reads_no_frames() {
        let dir = tmpdir("hostile-flood");
        let mut store = crate::store::Store::open(&dir, &[9u8; 32]).expect("store");
        for slot in 1..=256u64 {
            store.append(&envelope(slot)).expect("append");
        }

        let mut lim = SyncLimiter::default();
        let hostile = PeerId::random();
        let t0 = Instant::now();
        let before = crate::store::sync_frames_scanned();
        let mut answered = 0usize;
        let mut refused = 0usize;
        for _ in 0..1_000 {
            // Exactly what `serve_sync` does, minus the libp2p response
            // channel (which cannot be constructed outside the swarm).
            match lim.begin(hostile, t0) {
                Ok(permit) => {
                    let page = read_sync_page(&dir, &permit, u64::MAX, MAX_SYNC_BLOCKS);
                    assert!(page.is_empty(), "nothing is past u64::MAX");
                    lim.release(permit);
                    answered += 1;
                }
                Err(_) => refused += 1,
            }
        }
        let scanned = crate::store::sync_frames_scanned() - before;

        assert_eq!(
            answered as f64, SYNC_ANSWER_BURST,
            "a peer got {answered} answers out of 1,000 requests at one instant;              the bucket allows {SYNC_ANSWER_BURST}"
        );
        assert_eq!(refused, 1_000 - answered, "every other request must be refused, not queued");
        assert_eq!(
            scanned, 0,
            "answering {answered} tip-requests parsed {scanned} block headers; with the              slot index it must parse none"
        );

        // Not vacuous: the same code, asked for real blocks, serves them.
        let permit = lim.begin(PeerId::random(), t0).expect("an honest peer is admitted");
        let page = read_sync_page(&dir, &permit, 0, MAX_SYNC_BLOCKS);
        lim.release(permit);
        assert_eq!(page.len(), MAX_SYNC_BLOCKS, "a from-genesis page still comes back full");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A REFUSED request must not hand back an in-flight slot it never took.
    ///
    /// This is the hole the first cut of the fix left open, and it is the
    /// reason [`SyncLimiter::release`] consumes a permit instead of taking a
    /// `PeerId`. Refusals travel down the same response channel as answers, so
    /// releasing by peer id there meant a peer that had just tripped the
    /// in-flight cap freed a slot per refusal it provoked — the flood paid for
    /// itself and the cap stopped binding. The loop below mirrors the swarm
    /// loop's drain of that channel exactly.
    #[test]
    fn refused_requests_do_not_free_in_flight_slots() {
        let mut lim = SyncLimiter::default();
        let hostile = PeerId::random();
        let t0 = Instant::now();

        // Slow answers still being built: the cap is full.
        let mut in_flight = Vec::new();
        for _ in 0..MAX_INFLIGHT_SYNC_PER_PEER {
            in_flight.push(lim.begin(hostile, t0).expect("under the cap"));
        }

        // The flood. Each refusal queues an empty answer, permit-less, on the
        // same channel the real answers come back on.
        let mut queued: Vec<Option<SyncPermit>> = Vec::new();
        for _ in 0..64 {
            match lim.begin(hostile, t0) {
                Ok(_) => panic!("admitted a request over the in-flight cap"),
                Err(why) => {
                    assert_eq!(why, SyncRefusal::TooManyInFlight);
                    let (permit, answer) = refusal_answer(hostile, why);
                    let SyncResponse::Blocks { envelopes } = answer;
                    assert!(envelopes.is_empty(), "a refusal must cost no blocks");
                    queued.push(permit);
                }
            }
        }
        // The swarm loop drains it.
        for permit in queued {
            if let Some(permit) = permit {
                lim.release(permit);
            }
        }

        assert_eq!(
            lim.begin(hostile, t0).err(),
            Some(SyncRefusal::TooManyInFlight),
            "64 refusals bought the flooder its in-flight slots back"
        );
        for permit in in_flight {
            lim.release(permit);
        }
        let permit = lim.begin(hostile, t0).expect("the slots come back when the ANSWERS finish");
        lim.release(permit);
    }

    /// The two bounds that killed connections when they drifted apart.
    #[test]
    fn bounds_hold() {
        assert!(MAX_YAMUX_STREAMS > MAX_CONCURRENT_SYNC_STREAMS);
        assert!(REGOSSIP_SUPPRESS_TTL >= DUPLICATE_CACHE_TIME);
    }

    const MSG_ID_VECTOR: &[u8] = b"bloch p2p4 message id vector";

    fn msg_on(topic: &str) -> gossipsub::Message {
        gossipsub::Message {
            source: None,
            data: MSG_ID_VECTOR.to_vec(),
            sequence_number: None,
            topic: IdentTopic::new(topic).hash(),
        }
    }

    fn id_hex(id: &MessageId) -> String {
        crate::codec::hex(&id.0)
    }

    /// The shipped gate is inert, and an inert gate computes exactly the id
    /// every deployed node computes: SHA3-256 of the payload, first 16 bytes,
    /// whatever the topic and whatever the clock. The vector was produced
    /// outside this crate.
    #[test]
    fn inert_message_id_is_the_legacy_payload_hash() {
        assert_eq!(GOSSIP_TOPIC_MSG_ID_ACTIVATION_EPOCH, u64::MAX, "the gate ships inert");
        assert_eq!(topic_msg_id_activation_epoch(None), Ok(u64::MAX));
        let inert = MessageIdSchedule::new(1_700_000_000_000, 30_000, u64::MAX);
        assert_eq!(inert, MessageIdSchedule::INERT);
        for now_ms in [0, 1_700_000_000_000, u64::MAX] {
            for topic in [TOPIC_BLOCKS, TOPIC_ATTESTATIONS, TOPIC_TXS] {
                assert_eq!(
                    id_hex(&inert.message_id_at(now_ms, &msg_on(topic))),
                    "f28240f18615e38e81ffc059b7ccfd8e",
                );
            }
        }
        // And through the config gossipsub is actually given.
        let cfg = gossipsub_config(MessageIdSchedule::INERT).expect("config builds");
        assert_eq!(id_hex(&cfg.message_id(&msg_on(TOPIC_TXS))), "f28240f18615e38e81ffc059b7ccfd8e");
    }

    /// Once active, the same bytes on two topics are two messages: a payload
    /// seen (and rejected) on the wrong topic no longer occupies the id of
    /// the honest copy on the right one. Fixed vectors pin the function
    /// across toolchains and releases.
    #[test]
    fn topic_bound_message_id_separates_topics_and_is_stable() {
        let active = MessageIdSchedule::new(0, 1_000, 0);
        let blocks = active.message_id_at(0, &msg_on(TOPIC_BLOCKS));
        let txs = active.message_id_at(0, &msg_on(TOPIC_TXS));
        assert_ne!(blocks, txs, "one payload on two topics must not share an id");
        assert_eq!(id_hex(&blocks), "b4c07af1606bd6173250e7293167fea9");
        assert_eq!(id_hex(&txs), "a0a95baeeb5d243128d304319a8d0345");
        assert_ne!(blocks, legacy_message_id(MSG_ID_VECTOR));
        assert_eq!(blocks, active.message_id_at(u64::MAX, &msg_on(TOPIC_BLOCKS)), "deterministic");
        // The live closure, with the activation instant long past.
        let cfg = gossipsub_config(active).expect("config builds");
        assert_eq!(cfg.message_id(&msg_on(TOPIC_BLOCKS)), blocks);
        assert_eq!(cfg.message_id(&msg_on(TOPIC_TXS)), txs);
    }

    /// The switch is the first millisecond of the activation epoch, on every
    /// node alike; an instant that does not fit in a `u64` never arrives.
    #[test]
    fn message_id_switches_exactly_at_the_activation_epoch() {
        let (genesis, slot_ms, epoch) = (1_000_000u64, 30_000u64, 7u64);
        let at = genesis + epoch * bloch_pos_committee::SLOTS_PER_EPOCH * slot_ms;
        let schedule = MessageIdSchedule::new(genesis, slot_ms, epoch);
        let m = msg_on(TOPIC_BLOCKS);
        assert_eq!(schedule.message_id_at(at - 1, &m), legacy_message_id(MSG_ID_VECTOR));
        assert_eq!(schedule.message_id_at(at, &m), topic_bound_message_id(&m.topic, MSG_ID_VECTOR));
        assert_eq!(MessageIdSchedule::new(genesis, slot_ms, u64::MAX - 1), MessageIdSchedule::INERT);
    }

    /// The override is a decimal epoch or a refusal to start — never a silent
    /// fallback that leaves one node on the other id function.
    #[test]
    fn message_id_epoch_override_is_strict() {
        use std::ffi::OsStr;
        assert_eq!(topic_msg_id_activation_epoch_for(Some(OsStr::new("7400")), true), Ok(7400));
        assert_eq!(topic_msg_id_activation_epoch_for(Some(OsStr::new("0")), true), Ok(0));
        for bad in ["", "+7", "7400 ", "0x10", "epoch", "18446744073709551616"] {
            assert!(topic_msg_id_activation_epoch_for(Some(OsStr::new(bad)), true).is_err(), "{bad:?}");
        }
    }

    /// Review round 2, GATE-09: outside development builds the epoch is the
    /// compiled constant; a set override refuses to start instead of putting
    /// one node on an id function its peers cannot see.
    #[test]
    fn message_id_epoch_override_is_refused_outside_development_builds() {
        use std::ffi::OsStr;
        assert_eq!(topic_msg_id_activation_epoch_for(None, false), Ok(GOSSIP_TOPIC_MSG_ID_ACTIVATION_EPOCH));
        for value in ["7400", "0", "18446744073709551615", "", "epoch"] {
            let err = topic_msg_id_activation_epoch_for(Some(OsStr::new(value)), false).unwrap_err();
            assert!(err.contains(GOSSIP_TOPIC_MSG_ID_EPOCH_ENV) && err.contains("unset"), "{err}");
        }
        // The shipped default build is not a development build.
        assert_eq!(
            GOSSIP_TOPIC_MSG_ID_EPOCH_OVERRIDE_ALLOWED,
            cfg!(any(
                feature = "devnet-randao-recommit",
                feature = "devnet-l2-deposits",
                feature = "l2-activation-rehearsal"
            ))
        );
        assert_eq!(
            topic_msg_id_activation_epoch(Some(OsStr::new("7400"))).is_ok(),
            GOSSIP_TOPIC_MSG_ID_EPOCH_OVERRIDE_ALLOWED
        );
    }

    /// A Genesis-4 node must not be able to talk to a Genesis-3 one. The
    /// Genesis-3 values are hard-coded here on purpose: this test fails if
    /// someone ever "simplifies" a prefix back to the default.
    #[test]
    fn protocol_ids_differ_from_genesis3() {
        assert_ne!(GOSSIP_PROTOCOL_PREFIX, "");
        assert_ne!(SYNC_PROTOCOL.as_ref(), "/bloch/sync/1");
        assert_ne!(IDENTIFY_PROTOCOL, "/bloch-sis/1.0.0");
        for t in [TOPIC_BLOCKS, TOPIC_ATTESTATIONS, TOPIC_TXS] {
            assert!(t.starts_with("bloch-g4/"), "{t} is not in the Genesis-4 namespace");
        }
        // The prefix must be a real one and not the library default (which is
        // `/meshsub`, exactly what Genesis-3 negotiates). `Config` exposes no
        // public reader for its protocol ids, so this asserts the input the
        // builder is given; `gossipsub_config` is the single place it is used.
        assert!(
            GOSSIP_PROTOCOL_PREFIX.starts_with("/bloch-g4"),
            "the gossipsub prefix left the Genesis-4 namespace"
        );
        assert_ne!(GOSSIP_PROTOCOL_PREFIX, "/meshsub", "that is the default Genesis-3 speaks");

        let cfg = gossipsub_config(MessageIdSchedule::INERT).expect("config builds");
        assert!(cfg.validate_messages(), "gossip.rs cannot gate relay without validate_messages");
        assert_eq!(cfg.duplicate_cache_time(), DUPLICATE_CACHE_TIME);
        assert!(
            REGOSSIP_SUPPRESS_TTL >= cfg.duplicate_cache_time(),
            "the suppression window is shorter than the cache it exists to match"
        );
    }

    #[test]
    fn sync_frames_round_trip() {
        let req = SyncRequest::GetBlocks { after_slot: 4242, limit: 64 };
        assert_eq!(decode_sync_request(&encode_sync_request(&req)).unwrap(), req);

        let resp = SyncResponse::Blocks { envelopes: vec![vec![1, 2, 3], vec![], vec![9; 100]] };
        assert_eq!(decode_sync_response(&encode_sync_response(&resp)).unwrap(), resp);
    }

    #[test]
    fn sync_frames_reject_trailing_bytes() {
        let mut b = encode_sync_request(&SyncRequest::GetBlocks { after_slot: 1, limit: 1 });
        b.push(0);
        assert!(decode_sync_request(&b).is_err(), "encode(x) ‖ junk must not decode");

        let mut b = encode_sync_response(&SyncResponse::Blocks { envelopes: vec![vec![7]] });
        b.push(0);
        assert!(decode_sync_response(&b).is_err());
    }

    #[test]
    fn sync_response_block_cap_is_enforced_on_decode() {
        // A hostile peer claiming more blocks than the cap must be refused
        // before the decoder allocates for them.
        let mut b = vec![SYNC_TAG_BLOCKS];
        b.extend_from_slice(&((MAX_SYNC_BLOCKS as u32) + 1).to_le_bytes());
        assert!(decode_sync_response(&b).is_err());
    }

    // ── Two live swarms on localhost ────────────────────────────────────────
    //
    // These bring up real sockets, a real noise handshake, a real gossipsub
    // mesh and the real request-response protocol. They deliberately do NOT
    // run consensus: what is under test is the transport, and a test that also
    // had to wait for sortition, proposals and fork choice would fail for
    // reasons that have nothing to do with the network. Consensus over this
    // transport is covered end-to-end by tests/cold_start.rs.

    use bloch_pos_committee::header::{BlockEnvelope, BlockHeaderV4, Body, VERSION_G4};
    use std::sync::mpsc::Receiver;

    fn envelope(slot: u64) -> BlockEnvelope {
        BlockEnvelope {
            header: BlockHeaderV4 {
                version: VERSION_G4,
                parent: [1; 32],
                state_root: [2; 32],
                body_root: [3; 32],
                slot,
                proposer_index: 0,
                randao_reveal: [4; 32],
                randao_mix: [5; 32],
                justified_root: [6; 32],
                finalized_root: [7; 32],
                attestation_root: [8; 32],
                coherence_root: [9; 32],
            },
            // Non-trivial length so a page is not accidentally tiny, and
            // slot-dependent so every block has a distinct message id.
            proposer_sig: vec![(slot % 251) as u8; 96],
            body: Body { transactions: Vec::new(), attestations: Vec::new() },
        }
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bloch-pos-p2p-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        d
    }

    #[test]
    fn start_waits_for_the_listener_to_bind() {
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").expect("occupy port");
        let port = occupied.local_addr().expect("occupied address").port();
        let addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/{port}")
            .parse()
            .expect("multiaddr");
        let dir = tmpdir("bind-readiness");
        let (events, _rx) = std::sync::mpsc::channel();

        let result = start(
            Config {
                listen: vec![addr],
                peers: Vec::new(),
                data_dir: dir,
                max_peers: 1,
                behind_proxy: true,
                genesis_time_ms: 0,
                slot_ms: 1_000,
            },
            events,
            Arc::new(AtomicU64::new(0)),
            crate::net::QueueBudget::new(),
        );

        let error = match result {
            Ok(_) => panic!("start reported ready without owning its port"),
            Err(error) => error,
        };
        assert_ne!(
            error.kind(),
            io::ErrorKind::TimedOut,
            "occupied port was noticed only by the generic startup timeout: {error}",
        );
    }

    struct Node {
        handle: Handle,
        rx: Receiver<NetEvent>,
        head: Arc<AtomicU64>,
        addr: Multiaddr,
        _dir: PathBuf,
    }

    /// Bring up one node's transport over a store seeded with blocks at slots
    /// `1..=blocks`.
    fn node(tag: &str, blocks: u64, peers: &[Multiaddr]) -> Node {
        let dir = tmpdir(tag);
        let mut store = crate::store::Store::open(&dir, &[9u8; 32]).expect("store");
        for slot in 1..=blocks {
            store.append(&envelope(slot)).expect("append");
        }
        let requested_addr: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().expect("addr");
        let (tx, rx) = std::sync::mpsc::channel();
        let head = Arc::new(AtomicU64::new(blocks));
        let handle = start(
            Config {
                listen: vec![requested_addr],
                peers: peers.to_vec(),
                data_dir: dir.clone(),
                max_peers: 16,
                // Every node in these tests shares 127.0.0.1, and the
                // colocation penalty is -50 × (peers_on_ip − 3)². It reaches
                // `graylist_threshold` (-400) at SIX peers on one IP, not four
                // — `peer_score_params` says six and is the number to trust;
                // four scores -50 and graylists nobody. So this flag is not
                // what keeps these tests alive at their current size. It is set
                // because it is the same switch a fleet behind one proxy needs,
                // and because a test that grows two more nodes would otherwise
                // graylist itself with nothing in the output to say so.
                behind_proxy: true,
                genesis_time_ms: 0,
                slot_ms: 1_000,
            },
            tx,
            head.clone(),
            crate::net::QueueBudget::new(),
        )
        .expect("p2p starts");
        let addr = handle
            .listen_addrs()
            .first()
            .cloned()
            .expect("p2p start confirms its listen address");
        Node { handle, rx, head, addr, _dir: dir }
    }

    /// Collect events until `want` blocks have arrived or the deadline passes.
    fn collect_blocks(rx: &Receiver<NetEvent>, want: usize, secs: u64) -> Vec<u64> {
        let deadline = Instant::now() + Duration::from_secs(secs);
        let mut slots = Vec::new();
        while slots.len() < want && Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(NetEvent::Block(env, _)) => slots.push(env.header.slot),
                Ok(_) => {}
                Err(_) => {}
            }
        }
        slots
    }

    /// Two nodes must form a mesh and keep it: after the first delivery lands,
    /// every subsequent publish must land too.
    ///
    /// "No `NoPeersSubscribedToTopic` in regime" is asserted by *observation*
    /// rather than by grepping a log: that error is precisely the state in
    /// which a publish reaches nobody, so a run of publishes that all arrive is
    /// the same claim, made where it cannot drift out of date. This is the
    /// regression test for the 2026-08-07 pair of mesh defects — with either of
    /// them present, the mesh never holds a peer and this test never sees a
    /// single block.
    #[test]
    fn two_nodes_form_a_mesh_and_keep_exchanging_blocks() {
        let a = node("mesh-a", 0, &[]);
        let b = node("mesh-b", 0, &[a.addr.clone()]);

        // Gossipsub needs the subscription exchange and a heartbeat before a
        // publish has anywhere to go, so the first block is retried — with
        // DIFFERENT bytes each attempt, which is not a detail. The message id
        // is a content hash and `publish()` inserts into the duplicate cache
        // before it looks for peers, so a retry of the identical block is
        // refused locally for the next 30 s and never leaves the node. That is
        // the same defect Genesis-3 hit twice (a re-announce and an IBD
        // re-request, both silently swallowed as `Duplicate`); a test that
        // re-published one fixed block would hang for reasons it blamed on the
        // mesh.
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut attempt = 0u64;
        let mut connected = false;
        while Instant::now() < deadline && !connected {
            attempt += 1;
            a.handle.broadcast(crate::net::block_frame(&envelope(900 + attempt)));
            connected = !collect_blocks(&b.rx, 1, 1).is_empty();
        }
        assert!(connected, "the mesh never formed: no block ever reached the peer");

        // Drain whatever else the retry loop put in flight, so the next
        // assertion is about the publishes it names and nothing else.
        while b.rx.recv_timeout(Duration::from_millis(300)).is_ok() {}

        // In regime now. Ten distinct blocks, one publish each, all must land.
        for slot in 2..=11u64 {
            a.handle.broadcast(crate::net::block_frame(&envelope(slot)));
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut got: Vec<u64> = Vec::new();
        while got.len() < 10 && Instant::now() < deadline {
            if let Ok(NetEvent::Block(env, _)) = b.rx.recv_timeout(Duration::from_millis(200)) {
                if (2..=11).contains(&env.header.slot) {
                    got.push(env.header.slot);
                }
            }
        }
        got.sort_unstable();
        assert_eq!(
            got,
            (2..=11).collect::<Vec<_>>(),
            "the mesh dropped publishes after it had formed"
        );

        // And it is bidirectional — b was never told about a, it only accepted
        // a's dial, and it must still be able to publish back.
        b.handle.broadcast(crate::net::block_frame(&envelope(500)));
        assert_eq!(collect_blocks(&a.rx, 1, 20), vec![500], "reverse direction never delivered");

        // The producer's maximum envelope must fit the real gossipsub codec,
        // not merely our block encoder. Signature bytes are synthetic here:
        // this fixture exercises transport delivery, not block validation.
        let mut boundary = envelope(501);
        let original_size = crate::codec::encode_envelope(&boundary).len();
        boundary.proposer_sig.resize(boundary.proposer_sig.len() + MAX_PROPOSAL_ENVELOPE_BYTES - original_size, 0);
        assert_eq!(crate::codec::encode_envelope(&boundary).len(), MAX_PROPOSAL_ENVELOPE_BYTES);
        b.handle.broadcast(crate::net::block_frame(&boundary));
        assert_eq!(collect_blocks(&a.rx, 1, 20), vec![501], "producer-sized gossip frame did not fit actual transport");
    }

    /// The exchange's question, at the transport layer: a node with an EMPTY
    /// store asks from genesis and must receive the whole chain — which means
    /// the answer has to be paginated, because one response is capped at
    /// [`MAX_SYNC_BLOCKS`].
    #[test]
    fn a_cold_node_is_served_the_whole_chain_from_genesis() {
        // Deliberately more than two full pages, so this fails if the
        // page-chasing loop is removed and only the first answer arrives.
        let total = (MAX_SYNC_BLOCKS * 2 + 37) as u64;
        let server = node("cold-server", total, &[]);
        let cold = node("cold-client", 0, &[server.addr.clone()]);
        assert_eq!(cold.head.load(Ordering::Relaxed), 0, "the cold node starts at genesis");

        let mut got = collect_blocks(&cold.rx, total as usize, 60);
        got.sort_unstable();
        assert_eq!(
            got.len(),
            total as usize,
            "a node asking from genesis got {} of {total} blocks — pagination stopped early",
            got.len()
        );
        assert_eq!(got.first(), Some(&1), "the walk did not start at the first block");
        assert_eq!(got.last(), Some(&total), "the walk did not reach the tip");
        assert_eq!(got, (1..=total).collect::<Vec<_>>(), "a block was skipped");
    }

    /// A node that was there, went away, and came back gets exactly the gap.
    #[test]
    fn a_restarted_node_recovers_only_what_it_missed() {
        let total = 200u64;
        let missed_from = 60u64;
        let server = node("restart-server", total, &[]);
        let restarted = node("restart-client", missed_from, &[server.addr.clone()]);
        assert_eq!(restarted.head.load(Ordering::Relaxed), missed_from);

        let want = (total - missed_from) as usize;
        let mut got = collect_blocks(&restarted.rx, want, 60);
        got.sort_unstable();
        assert_eq!(
            got,
            ((missed_from + 1)..=total).collect::<Vec<_>>(),
            "a restarted node did not get exactly the blocks after its head"
        );
    }

    #[test]
    fn verdict_maps_onto_gossipsub_verbs() {
        // Ignore must never become Reject: that mapping is how a mesh
        // graylists its honest peers.
        assert!(matches!(MessageAcceptance::from(Verdict::Accept), MessageAcceptance::Accept));
        assert!(matches!(MessageAcceptance::from(Verdict::Ignore), MessageAcceptance::Ignore));
        assert!(matches!(MessageAcceptance::from(Verdict::Reject), MessageAcceptance::Reject));
    }
}
