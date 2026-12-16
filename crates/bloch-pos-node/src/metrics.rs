// SPDX-License-Identifier: AGPL-3.0-or-later

//! Operational metrics + health endpoint for the Genesis-4 node.
//!
//! ## Why this exists (audit C-R6-2)
//!
//! Observability regressed to ZERO across the PoS migration: the retired
//! Genesis-3 node had a full Prometheus stack
//! (`legacy/genesis3-node/src/metrics/`), the pool proxy has one
//! (`pool-proxy/src/metrics.rs`), and the binary the live chain actually runs
//! had nothing — no `/health`, no counters, no way to alert on the incidents
//! the fleet has already hit for real: OOM/restart loops, a validator that
//! boots but never signs, disk-full, finality stalls, nodes silently behind
//! the wall clock, the 21-minute mute replay window.
//!
//! ## Shape
//!
//! Same conventions as `pool-proxy/src/metrics.rs`, same server discipline as
//! `rpc.rs`: no external HTTP crate, blocking `std::net`, one thread per
//! connection, bounded reads, `Connection: close`. Series are `bloch_pos_*`
//! (the proxy's are `bloch_pool_*`, the G3 node's were `bloch_*`).
//!
//! The registry is a process-wide `static` of const-initialised atomics
//! rather than an `Arc` threaded through every constructor. That is a
//! deliberate trade: the engine has dozens of test constructors and this
//! module must never force consensus code to change shape to be observed.
//! Every write is a relaxed atomic store/add — nothing here synchronises
//! anything, decides anything, or can fail.
//!
//! ## What this must never become
//!
//! A read layer only. It observes committed state and process events; it must
//! never feed a value BACK into consensus, gate a duty, or grow a write
//! endpoint. The server answers GET and nothing else.
//!
//! ## Health contract (for systemd/uptime probes and the fleet monitor)
//!
//! `GET /health` answers `200 {"status":"ok",...}` when the consensus thread
//! has proven itself alive recently (its slot loop stamps
//! [`NodeMetrics::heartbeat_unix`] every turn, and turns are bounded at
//! 500 ms), and `503 {"status":"stalled",...}` when that stamp is older than
//! [`HEALTH_STALE_SECS`]. A booting node that is still replaying its block
//! log has never stamped at all and reports `503 {"status":"starting"}` —
//! which is exactly right for a readiness probe: the RPC is mute during
//! replay too (the 2026-08-21 incident), and this is the first endpoint that
//! can say so from the outside.
//!
//! `GET /metrics` is the Prometheus text exposition. Everything `/health`
//! decides on is also exported there, so alerting can be richer than the
//! binary ok/stalled — `behind_by_slots`, `is_syncing`, peer counts, epochs
//! since finality advanced, and the incident counters.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// `/health` reports `stalled` when the engine's heartbeat is older than
/// this. The slot loop stamps it at least every 500 ms (`recv_timeout` is
/// clamped to 500 ms), so 30 s of silence means the consensus thread is
/// wedged, not busy.
///
/// R3 M-5: this threshold ALONE used to decide `stalled`, and that premise is
/// false under RPC load — `EngineEvent::Rpc` is drained on the SAME loop that
/// stamps the heartbeat (`engine.rs`'s metrics-turn block runs once per
/// outer-loop iteration, before waiting on the next batch of events), so a
/// burst of heavy queries that takes longer than 30 s to work through leaves
/// the heartbeat stale while the node is doing exactly what it was asked.
/// See [`NodeMetrics::health`] for the corroborated verdict this now feeds;
/// this constant keeps its old meaning as the floor under
/// `last_applied_unix`'s age, and as the sole signal when a caller has never
/// populated the slot-progress gauges at all (a bare test registry, say).
pub const HEALTH_STALE_SECS: u64 = 30;

/// `/health`'s slot-progress corroboration (R3 M-5): even with a fresh
/// heartbeat, a head more than this many slots behind a LIVE computation of
/// the wall clock (`now - genesis_unix`, divided by `slot_secs` — not the
/// stored `wall_slot` gauge, which a truly wedged engine thread would freeze
/// right alongside the heartbeat) means this node has genuinely stopped
/// making consensus progress. Four slots is a small multiple of ordinary
/// proposal/network jitter — enough grace to absorb a legitimate RPC burst
/// (which the heartbeat-only check above would flag as an urgent 30 s
/// heartbeat problem) without masking a real stall, which needs BOTH this
/// lag and a stale `last_applied_unix` to fire (see `health`).
pub const HEALTH_MAX_SLOT_LAG: u64 = 4;

/// Socket read/write timeout — same rationale as `rpc.rs::IO_TIMEOUT`, but
/// shorter: a scrape is a GET with no body.
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest request head accepted. A Prometheus scrape's head is <200 bytes.
const MAX_HEAD_BYTES: usize = 8 * 1024;

/// Connections served concurrently. A scraper plus a probe plus slack; past
/// this the listener answers 503 and closes rather than spawning threads.
const MAX_CONNECTIONS: usize = 16;

/// One source may occupy only a quarter of the worker budget. Four concurrent
/// scrapes from one monitoring address are already more than an honest
/// Prometheus/health-probe pair needs, while leaving twelve slots for other
/// operators behind distinct addresses.
const MAX_CONNECTIONS_PER_IP: usize = 4;

/// Holds both halves of metrics connection admission until its worker exits.
/// A guard makes every early return and panic release the global and per-IP
/// slots together instead of relying on matching decrements in every path.
struct MetricsConnectionPermit {
    _ip: crate::connection_limit::Permit,
    live: Arc<AtomicUsize>,
}

impl Drop for MetricsConnectionPermit {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

fn reserve_connection(
    ip: IpAddr,
    live: &Arc<AtomicUsize>,
    ip_limits: &Arc<crate::connection_limit::Limits>,
) -> Option<MetricsConnectionPermit> {
    let ip_permit = ip_limits.reserve(ip, MAX_CONNECTIONS_PER_IP)?;
    if live.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
        live.fetch_sub(1, Ordering::SeqCst);
        return None;
    }
    Some(MetricsConnectionPermit {
        _ip: ip_permit,
        live: Arc::clone(live),
    })
}

/// The process-wide registry. Const-initialised, so incrementing from
/// anywhere in the binary is one relaxed atomic op with no setup and no
/// locking; see the module doc for why this is a `static` and not an `Arc`.
pub static NODE: NodeMetrics = NodeMetrics::new();

/// Every counter and gauge the node exports. Counters end in `_total` and
/// only ever go up (within one process); gauges are point-in-time samples the
/// slot loop refreshes every turn.
pub struct NodeMetrics {
    // ── Incident counters — one per failure class the fleet actually hit ──
    /// Incremented exactly once, at boot. Under systemd `Restart=always` a
    /// crash/OOM loop shows up as this counter resetting to 1 over and over —
    /// `resets(bloch_pos_process_starts_total[1h])` IS the restart alarm.
    pub process_starts_total: AtomicU64,
    /// Block-log or index writes that failed (`ENOSPC` = the disk-full
    /// incident). The append failure is fatal by design (`engine.rs` exits
    /// rather than diverging RAM from disk), so this counts the moments
    /// BEFORE the exit — a scrape that catches 1 here, or a restart loop with
    /// `data_dir_fs_free_bytes` at zero, is the diagnosis.
    pub store_append_failures_total: AtomicU64,
    /// A keystore was loaded but the node cannot act as that validator (not
    /// in the committed registry / pending activation). The "validator was
    /// down and nothing said so" incident: the process is healthy, follows
    /// the chain, and signs nothing.
    pub validator_not_started_total: AtomicU64,
    /// Transitions into a finality stall (finalized epoch stopped advancing
    /// for [`crate::engine`]'s configured window while the wall clock moved
    /// on). Counts EDGES, not scrapes: a 3-hour stall is one increment.
    pub finality_stalls_total: AtomicU64,
    /// Blocks applied to the canonical chain (replay included).
    pub blocks_applied_total: AtomicU64,
    /// Blocks rejected by validation.
    pub blocks_rejected_total: AtomicU64,
    /// Equivocations captured by the gossip pool (two attestations, one
    /// validator, one slot). Logged loudly at the capture site (`engine.rs`'s
    /// `apply_decision`) since 2026-08's fix wave; this is the same event,
    /// exported so it can be alerted on rather than only grepped for.
    pub equivocations_observed_total: AtomicU64,
    /// Reorgs refused because they would have cut canonical history below
    /// this node's finality latch (R3 M-1). Mirrors
    /// `Engine::finality_rewinds_refused` every turn — see that field's doc
    /// in `engine.rs` for why the latch exists and why an unexported counter
    /// made the 6 -> 4 -> 2 -> 0 rewind a silent self-partition risk.
    pub finality_rewinds_refused_total: AtomicU64,
    /// Blocks this node refused because they are, or descend from, an
    /// operator-rejected root (`--reject-block-root`), at the door or
    /// truncated from the block log at boot. Mirrors
    /// `Engine::rejected_roots.refused` every turn.
    pub rejected_blocks_total: AtomicU64,

    // ── Gauges — sampled by the slot loop every turn ──
    /// Slot of the node's committed head.
    pub head_slot: AtomicU64,
    /// Slot the wall clock says it is.
    pub wall_slot: AtomicU64,
    /// `wall_slot - head_slot` (saturating). The "node is quietly behind"
    /// signal; on a healthy node this is 0 or 1.
    pub behind_by_slots: AtomicU64,
    /// Epochs of wall-clock outage still available before one restart block
    /// would exceed consensus `MAX_EPOCH_ADVANCE`. This is observability only:
    /// it is never read by consensus or duty selection.
    pub epoch_advance_headroom_epochs: AtomicU64,
    /// Historical size of the committed `fc_equivocators` set. This is a
    /// gauge, not the gossip event counter above: canonical reorgs can replace
    /// the state being observed even though the set is monotone within one
    /// branch.
    pub forkchoice_equivocators: AtomicU64,
    /// Members of the committed bar that remain in the current consensus
    /// roster. Exited validators remain in `forkchoice_equivocators` but do
    /// not contribute here.
    pub forkchoice_equivocators_active: AtomicU64,
    /// Leak-adjusted active stake excluded by the committed bar, in satoshis.
    pub forkchoice_equivocator_active_stake_sat: AtomicU64,
    /// Committed finalized epoch.
    pub finalized_epoch: AtomicU64,
    /// Committed justified epoch.
    pub justified_epoch: AtomicU64,
    /// Peers across whichever transports are live (devnet + libp2p summed).
    pub peer_count: AtomicU64,
    /// Devnet transport peers, or 0 if that transport is not running. There
    /// is no way to tell "not running" from "running with zero peers" here —
    /// unlike `net::Net::peer_counts`, which answers with `Option` — because
    /// a gauge has no absent state; a node running neither devnet nor libp2p
    /// is not a shape this binary supports, so the ambiguity is theoretical.
    pub peer_count_devnet: AtomicU64,
    /// Production (libp2p) transport peers, or 0 if not running. Same caveat
    /// as `peer_count_devnet`.
    pub peer_count_p2p: AtomicU64,
    /// Mempool entries.
    pub mempool_size: AtomicU64,
    /// 1 while the node considers itself syncing (behind and requesting
    /// blocks), else 0.
    pub is_syncing: AtomicU64,
    /// 1 when the loaded key matches an active registry record at the current
    /// wall epoch and boot-grace/doppelganger gates allow participation.
    /// Refreshed each engine turn; 0 during startup or without an eligible key.
    /// This does not prove a duty was selected, signed, included, or allowed
    /// by its durable slashing watermark.
    pub validator_active: AtomicU64,
    /// Unix seconds of the last time the finalized epoch advanced (stamped at
    /// boot to the boot time, so the gauge is never 0 on a live node).
    pub last_finality_advance_unix: AtomicU64,
    /// Unix seconds of the slot loop's most recent turn. Part of the liveness
    /// signal (see [`NodeMetrics::health`]); 0 until the loop first runs —
    /// i.e. for the whole replay window.
    pub heartbeat_unix: AtomicU64,
    /// Free bytes on the filesystem holding the data dir (0 if unreadable).
    /// The disk-full early warning; sampled once per slot.
    pub data_dir_fs_free_bytes: AtomicU64,
    /// Unix seconds the process started. Prometheus'
    /// `process_start_time_seconds` convention, exported under our prefix.
    pub process_start_unix: AtomicU64,
    /// Unix seconds of the last time a block was applied to the canonical
    /// chain — set from `Engine::last_applied_ms`, which moves on
    /// `apply_canonical` and `do_reorg` alone, never on a mere turn of the
    /// slot loop. R3 M-5's slot-progress signal: unlike `heartbeat_unix`,
    /// this cannot be kept fresh by RPC traffic alone, only by real consensus
    /// progress.
    pub last_applied_unix: AtomicU64,
    /// This node's manifest genesis time, in Unix seconds. Set once, at
    /// boot, and never again — used by `/health` to compute the CURRENT wall
    /// slot independently of the (possibly stale, if the engine thread is
    /// truly wedged) `wall_slot` gauge above. 0 means "never configured",
    /// which `health` treats as "no slot-progress data available" and falls
    /// back to heartbeat-only liveness (see `health`'s doc).
    pub genesis_unix: AtomicU64,
    /// This manifest's slot duration, in seconds (`max(1)` already applied at
    /// the write site — see `engine.rs`'s own `max(1)` precedent on the same
    /// division). Set once, at boot, alongside `genesis_unix`.
    pub slot_secs: AtomicU64,
    /// 1 when the on-disk keystore is sealed (`BPOSKEY2`), 0 when it is
    /// plaintext (`BPOSKEY1`) or absent (observer mode — nothing to seal).
    /// Read directly from the file's magic at boot, without depending on
    /// `keys.rs`'s internals, so a fleet upgrading ahead of the
    /// `LEAK_RECOVERY` flag day (which refuses a plaintext keystore) can
    /// alert on this BEFORE the flag day makes a plaintext key fatal.
    pub keystore_sealed: AtomicU64,
    /// Blocks parked rather than admitted to the canonical set right now:
    /// orphans waiting on a missing parent, plus branches parked by the
    /// finality latch (R3 M-1) rather than deleted. Zero on a healthy,
    /// caught-up node; sustained growth is the same "sync trouble" the
    /// orphan pool's own counters diagnose, made visible without a log grep.
    pub blocks_parked: AtomicU64,
    /// Stored side blocks the state transition has not judged, as the block
    /// door charges them (`engine::side_store_budget`): both rooms. Zero on
    /// a node with one chain in sight; bounded at 1,024.
    pub unjudged_side_blocks: AtomicU64,
    /// What those blocks are charged, in bytes: encoded length and
    /// bookkeeping. Bounded at 64 MiB.
    pub unjudged_side_block_bytes: AtomicU64,
    /// Of those blocks, the ones held in the room of configured peers:
    /// delivered by a configured peer when the shared room had no place.
    pub unjudged_side_blocks_from_configured_peers: AtomicU64,
    /// Authenticated blocks the door did not store because there was no
    /// room for another block the transition has not judged.
    pub side_blocks_not_stored_no_room_total: AtomicU64,
    /// Authenticated blocks the door did not store because their parent is
    /// canonical below this node's finalized checkpoint.
    pub side_blocks_not_stored_below_finality_total: AtomicU64,
    /// Stored blocks removed together with an ancestor the transition
    /// refused for something its block id fixes.
    pub side_blocks_removed_with_refused_ancestor_total: AtomicU64,
    /// Authenticated blocks the door did not store because a body vote's
    /// signature field is longer than any signing mode produces.
    pub blocks_refused_for_vote_signature_length_total: AtomicU64,
    /// Authenticated blocks the door did not store because their block id
    /// is in the memory by block id or in the memory of failed side
    /// blocks: no envelope with it passes the transition.
    pub side_blocks_not_stored_refused_id_total: AtomicU64,
    /// Blocks from the network the door neither stored nor parked because
    /// their parent's id is in the memory by block id: no block on that
    /// parent can apply.
    pub blocks_not_held_on_refused_parent_total: AtomicU64,
    /// Authenticated side blocks from gossip, or requested, that the door
    /// did not store because their parent's own state draws another
    /// proposer for their slot.
    pub side_blocks_not_stored_not_scheduled_total: AtomicU64,
    /// Authenticated blocks above the proposal count of their duty, beside
    /// the head, that the door did not run: their source had spent its
    /// allowance of runs that do not accept, for the wall slot.
    pub side_blocks_not_run_source_allowance_total: AtomicU64,
    /// Stored blocks beside the canonical chain that passed the state
    /// transition and hold their body: blocks a reorganisation took off the
    /// chain, and side-branch blocks validated without being adopted. A
    /// validated block holds no place in the rooms above; it stays stored
    /// until the finalized floor passes its slot.
    pub validated_side_blocks: AtomicU64,
    /// What those blocks weigh, in bytes: encoded length and bookkeeping,
    /// counted as for a block the transition has not judged.
    pub validated_side_block_bytes: AtomicU64,
    /// Network events reserved in the engine queue budget and not yet handled
    /// (`net::QueueBudget`, external audit 2026-09-07 O06). Bounded by
    /// `net::ENGINE_QUEUE_CAP`; sustained at the cap means the engine is not
    /// keeping up with its transports.
    pub net_queue_inflight: AtomicU64,
    /// Bytes reserved in the engine queue budget and not yet handled. Bounded
    /// by `net::ENGINE_QUEUE_BYTES_CAP` (64 MiB): the queue's whole
    /// contribution to resident memory, by construction.
    pub net_queue_bytes: AtomicU64,
    /// Blocks shed at admission because the budget was full. Any non-zero
    /// rate on a caught-up node is worth a look; on a replaying node it is
    /// expected and harmless (the sync pump asks again).
    pub net_shed_blocks_total: AtomicU64,
    /// Attestations shed at admission (re-gossiped by their authors).
    pub net_shed_attestations_total: AtomicU64,
    /// Transactions shed at admission (re-broadcast by their wallets). The
    /// first class to be shed under pressure, by policy.
    pub net_shed_transactions_total: AtomicU64,
    /// `--mesh-security` of this node: 0 plain, 1 offer, 2 require.
    pub mesh_security_mode: AtomicU64,
    /// Devnet-mesh sessions open now that run sealed (post-quantum
    /// handshake completed), both directions.
    pub mesh_sealed_sessions: AtomicU64,
    /// Sealed sessions established since start.
    pub mesh_sealed_sessions_total: AtomicU64,
    /// Plain sessions open now to an address this node dialed (`--peers`).
    pub mesh_plain_sessions_outbound: AtomicU64,
    pub mesh_plain_sessions_outbound_total: AtomicU64,
    /// Plain inbound sessions open now that delivered at least one
    /// well-formed frame (a port scan is not a session).
    pub mesh_plain_sessions_inbound: AtomicU64,
    pub mesh_plain_sessions_inbound_total: AtomicU64,
    /// Connections a `require` node refused because the peer did not speak
    /// the handshake, in either direction.
    pub mesh_plain_refused_total: AtomicU64,
    /// Signatures this node produced that failed verify-before-release and
    /// were withheld (one per failed attempt). Any non-zero value is a
    /// hardware fault or a mismatched keystore; three in a row abort the
    /// process, which then shows as a restart.
    pub signer_verify_failures_total: AtomicU64,
    /// Proposal slots lost because the proposer signature could not be
    /// produced after the slashing-protection watermark was spent.
    pub proposal_signature_failures_total: AtomicU64,
    /// Own blocks the real transition refused after they were built and
    /// signed: the slot is lost, the block is never broadcast.
    pub own_blocks_refused_total: AtomicU64,
    /// Proposals whose build ran past its time budget and was cut short:
    /// the transactions still unproven at that point were left out of the
    /// block (they stay pending).
    pub proposal_build_deadline_total: AtomicU64,
}

impl NodeMetrics {
    pub const fn new() -> Self {
        Self {
            process_starts_total: AtomicU64::new(0),
            store_append_failures_total: AtomicU64::new(0),
            validator_not_started_total: AtomicU64::new(0),
            finality_stalls_total: AtomicU64::new(0),
            blocks_applied_total: AtomicU64::new(0),
            blocks_rejected_total: AtomicU64::new(0),
            equivocations_observed_total: AtomicU64::new(0),
            finality_rewinds_refused_total: AtomicU64::new(0),
            rejected_blocks_total: AtomicU64::new(0),
            head_slot: AtomicU64::new(0),
            wall_slot: AtomicU64::new(0),
            behind_by_slots: AtomicU64::new(0),
            epoch_advance_headroom_epochs: AtomicU64::new(
                bloch_pos_committee::params::MAX_EPOCH_ADVANCE,
            ),
            forkchoice_equivocators: AtomicU64::new(0),
            forkchoice_equivocators_active: AtomicU64::new(0),
            forkchoice_equivocator_active_stake_sat: AtomicU64::new(0),
            finalized_epoch: AtomicU64::new(0),
            justified_epoch: AtomicU64::new(0),
            peer_count: AtomicU64::new(0),
            peer_count_devnet: AtomicU64::new(0),
            peer_count_p2p: AtomicU64::new(0),
            mempool_size: AtomicU64::new(0),
            is_syncing: AtomicU64::new(0),
            validator_active: AtomicU64::new(0),
            last_finality_advance_unix: AtomicU64::new(0),
            heartbeat_unix: AtomicU64::new(0),
            data_dir_fs_free_bytes: AtomicU64::new(0),
            process_start_unix: AtomicU64::new(0),
            last_applied_unix: AtomicU64::new(0),
            genesis_unix: AtomicU64::new(0),
            slot_secs: AtomicU64::new(0),
            keystore_sealed: AtomicU64::new(0),
            blocks_parked: AtomicU64::new(0),
            unjudged_side_blocks: AtomicU64::new(0),
            unjudged_side_block_bytes: AtomicU64::new(0),
            unjudged_side_blocks_from_configured_peers: AtomicU64::new(0),
            side_blocks_not_stored_no_room_total: AtomicU64::new(0),
            side_blocks_not_stored_below_finality_total: AtomicU64::new(0),
            side_blocks_removed_with_refused_ancestor_total: AtomicU64::new(0),
            blocks_refused_for_vote_signature_length_total: AtomicU64::new(0),
            side_blocks_not_stored_refused_id_total: AtomicU64::new(0),
            blocks_not_held_on_refused_parent_total: AtomicU64::new(0),
            side_blocks_not_stored_not_scheduled_total: AtomicU64::new(0),
            side_blocks_not_run_source_allowance_total: AtomicU64::new(0),
            validated_side_blocks: AtomicU64::new(0),
            validated_side_block_bytes: AtomicU64::new(0),
            net_queue_inflight: AtomicU64::new(0),
            net_queue_bytes: AtomicU64::new(0),
            net_shed_blocks_total: AtomicU64::new(0),
            net_shed_attestations_total: AtomicU64::new(0),
            net_shed_transactions_total: AtomicU64::new(0),
            mesh_security_mode: AtomicU64::new(0),
            mesh_sealed_sessions: AtomicU64::new(0),
            mesh_sealed_sessions_total: AtomicU64::new(0),
            mesh_plain_sessions_outbound: AtomicU64::new(0),
            mesh_plain_sessions_outbound_total: AtomicU64::new(0),
            mesh_plain_sessions_inbound: AtomicU64::new(0),
            mesh_plain_sessions_inbound_total: AtomicU64::new(0),
            mesh_plain_refused_total: AtomicU64::new(0),
            signer_verify_failures_total: AtomicU64::new(0),
            proposal_signature_failures_total: AtomicU64::new(0),
            own_blocks_refused_total: AtomicU64::new(0),
            proposal_build_deadline_total: AtomicU64::new(0),
        }
    }

    /// One relaxed increment. Counters only.
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// One relaxed store. Gauges only.
    pub fn set(gauge: &AtomicU64, v: u64) {
        gauge.store(v, Ordering::Relaxed);
    }

    fn get(&self, g: &AtomicU64) -> u64 {
        g.load(Ordering::Relaxed)
    }

    /// Render the Prometheus text exposition format. A pure projection of the
    /// atomics — testable without a socket, same principle as
    /// `rpc.rs`'s formatting free functions.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(4096);
        let mut series = |name: &str, kind: &str, help: &str, v: u64| {
            out.push_str("# HELP ");
            out.push_str(name);
            out.push(' ');
            out.push_str(help);
            out.push_str("\n# TYPE ");
            out.push_str(name);
            out.push(' ');
            out.push_str(kind);
            out.push('\n');
            out.push_str(name);
            out.push(' ');
            out.push_str(&v.to_string());
            out.push('\n');
        };
        series(
            "bloch_pos_process_starts_total",
            "counter",
            "Process boots; resets to 1 on every restart, so Prometheus resets() is the restart/OOM-loop alarm",
            self.get(&self.process_starts_total),
        );
        series(
            "bloch_pos_store_append_failures_total",
            "counter",
            "Block-log/index writes that failed (ENOSPC = disk full); the node exits after the first",
            self.get(&self.store_append_failures_total),
        );
        series(
            "bloch_pos_validator_not_started_total",
            "counter",
            "Boots where a keystore was present but the validator could not arm (not in registry / pending activation)",
            self.get(&self.validator_not_started_total),
        );
        series(
            "bloch_pos_finality_stalls_total",
            "counter",
            "Transitions into a finality stall (finalized epoch stopped advancing against the wall clock)",
            self.get(&self.finality_stalls_total),
        );
        series(
            "bloch_pos_blocks_applied_total",
            "counter",
            "Blocks applied to the canonical chain, replay included",
            self.get(&self.blocks_applied_total),
        );
        series(
            "bloch_pos_blocks_rejected_total",
            "counter",
            "Blocks rejected by validation",
            self.get(&self.blocks_rejected_total),
        );
        series(
            "bloch_pos_boundary_vote_drops_total",
            "counter",
            "Epoch-boundary votes admitted at inclusion but absent from the boundary partition; nonzero indicates consensus-roster divergence",
            bloch_pos_committee::transition::BOUNDARY_VOTE_DROPS.load(Ordering::Relaxed),
        );
        series(
            "bloch_pos_rejection_logs_suppressed_total",
            "counter",
            "Rejection diagnostics suppressed by bounded logging; validation and peer verdicts still execute",
            crate::net::rejection_log::suppressed_total(),
        );
        series(
            "bloch_pos_equivocations_observed_total",
            "counter",
            "Equivocations captured by the gossip pool (two attestations, one validator, one slot)",
            self.get(&self.equivocations_observed_total),
        );
        series(
            "bloch_pos_finality_rewinds_refused_total",
            "counter",
            "Reorgs refused because they would cut canonical history below this node's finality latch (R3 M-1)",
            self.get(&self.finality_rewinds_refused_total),
        );
        series(
            "bloch_pos_rejected_blocks_total",
            "counter",
            "Blocks refused because they are, or descend from, an operator-rejected root (--reject-block-root)",
            self.get(&self.rejected_blocks_total),
        );
        series(
            "bloch_pos_head_slot",
            "gauge",
            "Slot of the committed head",
            self.get(&self.head_slot),
        );
        series(
            "bloch_pos_wall_slot",
            "gauge",
            "Slot the wall clock says it is",
            self.get(&self.wall_slot),
        );
        series(
            "bloch_pos_behind_by_slots",
            "gauge",
            "wall_slot minus head_slot; 0-1 on a healthy node",
            self.get(&self.behind_by_slots),
        );
        series(
            "bloch_pos_epoch_advance_headroom_epochs",
            "gauge",
            "Wall-clock epochs remaining before one restart block exceeds consensus MAX_EPOCH_ADVANCE; alert before this reaches zero",
            self.get(&self.epoch_advance_headroom_epochs),
        );
        series(
            "bloch_pos_forkchoice_equivocators",
            "gauge",
            "Validators in the canonical state's permanent committed fork-choice bar",
            self.get(&self.forkchoice_equivocators),
        );
        series(
            "bloch_pos_forkchoice_equivocators_active",
            "gauge",
            "Committed fork-choice equivocators still present in the active consensus roster",
            self.get(&self.forkchoice_equivocators_active),
        );
        series(
            "bloch_pos_forkchoice_equivocator_active_stake_sat",
            "gauge",
            "Leak-adjusted active stake excluded by the committed fork-choice equivocator bar, in satoshis",
            self.get(&self.forkchoice_equivocator_active_stake_sat),
        );
        series(
            "bloch_pos_finalized_epoch",
            "gauge",
            "Committed finalized epoch",
            self.get(&self.finalized_epoch),
        );
        series(
            "bloch_pos_justified_epoch",
            "gauge",
            "Committed justified epoch",
            self.get(&self.justified_epoch),
        );
        series(
            "bloch_pos_peer_count",
            "gauge",
            "Connected peers across live transports",
            self.get(&self.peer_count),
        );
        series(
            "bloch_pos_peer_count_devnet",
            "gauge",
            "Connected peers on the devnet transport (0 if not running)",
            self.get(&self.peer_count_devnet),
        );
        series(
            "bloch_pos_peer_count_p2p",
            "gauge",
            "Connected peers on the production libp2p transport (0 if not running)",
            self.get(&self.peer_count_p2p),
        );
        series(
            "bloch_pos_mempool_size",
            "gauge",
            "Mempool entries",
            self.get(&self.mempool_size),
        );
        series(
            "bloch_pos_is_syncing",
            "gauge",
            "1 while behind and requesting blocks, else 0",
            self.get(&self.is_syncing),
        );
        series(
            "bloch_pos_validator_active",
            "gauge",
            "1 when the registered key is epoch-eligible and startup/doppelganger gates are open; not a completed-duty count",
            self.get(&self.validator_active),
        );
        series(
            "bloch_pos_last_finality_advance_unix",
            "gauge",
            "Unix seconds when the finalized epoch last advanced",
            self.get(&self.last_finality_advance_unix),
        );
        series(
            "bloch_pos_heartbeat_unix",
            "gauge",
            "Unix seconds of the slot loop's latest turn; 0 during boot/replay",
            self.get(&self.heartbeat_unix),
        );
        series(
            "bloch_pos_data_dir_fs_free_bytes",
            "gauge",
            "Free bytes on the filesystem holding the data dir",
            self.get(&self.data_dir_fs_free_bytes),
        );
        series(
            "bloch_pos_process_start_unix",
            "gauge",
            "Unix seconds the process started",
            self.get(&self.process_start_unix),
        );
        series(
            "bloch_pos_last_applied_unix",
            "gauge",
            "Unix seconds a block was last applied to the canonical chain (R3 M-5 slot-progress signal)",
            self.get(&self.last_applied_unix),
        );
        series(
            "bloch_pos_keystore_sealed",
            "gauge",
            "1 if the on-disk keystore is sealed (BPOSKEY2), 0 if plaintext or absent",
            self.get(&self.keystore_sealed),
        );
        series(
            "bloch_pos_blocks_parked",
            "gauge",
            "Blocks parked rather than admitted: orphans plus finality-latch-refused branches (R3 M-1)",
            self.get(&self.blocks_parked),
        );
        series(
            "bloch_pos_unjudged_side_blocks",
            "gauge",
            "Stored side blocks the state transition has not judged (bounded at 1024)",
            self.get(&self.unjudged_side_blocks),
        );
        series(
            "bloch_pos_unjudged_side_block_bytes",
            "gauge",
            "Bytes charged to stored side blocks the state transition has not judged (bounded at 64 MiB)",
            self.get(&self.unjudged_side_block_bytes),
        );
        series(
            "bloch_pos_unjudged_side_blocks_from_configured_peers",
            "gauge",
            "Unjudged stored side blocks held in the room of configured peers (bounded at 512)",
            self.get(&self.unjudged_side_blocks_from_configured_peers),
        );
        series(
            "bloch_pos_side_blocks_not_stored_no_room_total",
            "counter",
            "Authenticated blocks not stored: no room for another block the transition has not judged",
            self.get(&self.side_blocks_not_stored_no_room_total),
        );
        series(
            "bloch_pos_side_blocks_not_stored_below_finality_total",
            "counter",
            "Authenticated blocks not stored: parent is canonical below this node's finalized checkpoint",
            self.get(&self.side_blocks_not_stored_below_finality_total),
        );
        series(
            "bloch_pos_side_blocks_removed_with_refused_ancestor_total",
            "counter",
            "Stored blocks removed together with an ancestor the transition refused",
            self.get(&self.side_blocks_removed_with_refused_ancestor_total),
        );
        series(
            "bloch_pos_blocks_refused_for_vote_signature_length_total",
            "counter",
            "Authenticated blocks not stored: a body vote signature field longer than any signing mode produces",
            self.get(&self.blocks_refused_for_vote_signature_length_total),
        );
        series(
            "bloch_pos_side_blocks_not_stored_refused_id_total",
            "counter",
            "Authenticated blocks not stored: the transition refused a block with this id for something the id fixes",
            self.get(&self.side_blocks_not_stored_refused_id_total),
        );
        series(
            "bloch_pos_blocks_not_held_on_refused_parent_total",
            "counter",
            "Blocks neither stored nor parked: the transition refused their parent for something the parent's id fixes",
            self.get(&self.blocks_not_held_on_refused_parent_total),
        );
        series(
            "bloch_pos_side_blocks_not_stored_not_scheduled_total",
            "counter",
            "Authenticated side blocks not stored: their parent's own state draws another proposer for their slot",
            self.get(&self.side_blocks_not_stored_not_scheduled_total),
        );
        series(
            "bloch_pos_side_blocks_not_run_source_allowance_total",
            "counter",
            "Authenticated side blocks above the proposal count of their duty not run: their source had no run left in the wall slot",
            self.get(&self.side_blocks_not_run_source_allowance_total),
        );
        series(
            "bloch_pos_validated_side_blocks",
            "gauge",
            "Stored blocks beside the canonical chain that passed the state transition and hold their body",
            self.get(&self.validated_side_blocks),
        );
        series(
            "bloch_pos_validated_side_block_bytes",
            "gauge",
            "Bytes of the validated blocks beside the canonical chain: encoded length and bookkeeping",
            self.get(&self.validated_side_block_bytes),
        );
        series(
            "bloch_pos_net_queue_inflight",
            "gauge",
            "Network events reserved in the engine queue budget and not yet handled (cap 4096; audit 2026-09-07 O06)",
            self.get(&self.net_queue_inflight),
        );
        series(
            "bloch_pos_net_queue_bytes",
            "gauge",
            "Bytes reserved in the engine queue budget and not yet handled (cap 64 MiB; audit 2026-09-07 O06)",
            self.get(&self.net_queue_bytes),
        );
        series(
            "bloch_pos_net_shed_blocks_total",
            "counter",
            "Blocks shed at queue admission because the budget was full (recoverable: the sync pump asks again)",
            self.get(&self.net_shed_blocks_total),
        );
        series(
            "bloch_pos_net_shed_attestations_total",
            "counter",
            "Attestations shed at queue admission because the budget was full (recoverable: re-gossiped)",
            self.get(&self.net_shed_attestations_total),
        );
        series(
            "bloch_pos_net_shed_transactions_total",
            "counter",
            "Transactions shed at queue admission because the budget was full (recoverable: re-broadcast); shed first by policy",
            self.get(&self.net_shed_transactions_total),
        );
        series(
            "bloch_pos_mesh_security_mode",
            "gauge",
            "--mesh-security of this node: 0 plain, 1 offer, 2 require",
            self.get(&self.mesh_security_mode),
        );
        series(
            "bloch_pos_mesh_sealed_sessions",
            "gauge",
            "Devnet-mesh sessions open now that completed the post-quantum handshake (both directions)",
            self.get(&self.mesh_sealed_sessions),
        );
        series(
            "bloch_pos_mesh_sealed_sessions_total",
            "counter",
            "Devnet-mesh sessions that completed the post-quantum handshake since start",
            self.get(&self.mesh_sealed_sessions_total),
        );
        series(
            "bloch_pos_mesh_plain_sessions_outbound",
            "gauge",
            "Plain (unencrypted) sessions open now to a --peers address; 0 on every node before a peer loses its plain access",
            self.get(&self.mesh_plain_sessions_outbound),
        );
        series(
            "bloch_pos_mesh_plain_sessions_outbound_total",
            "counter",
            "Plain sessions established to a --peers address since start",
            self.get(&self.mesh_plain_sessions_outbound_total),
        );
        series(
            "bloch_pos_mesh_plain_sessions_inbound",
            "gauge",
            "Plain inbound sessions open now that delivered at least one well-formed frame",
            self.get(&self.mesh_plain_sessions_inbound),
        );
        series(
            "bloch_pos_mesh_plain_sessions_inbound_total",
            "counter",
            "Plain inbound sessions that delivered at least one well-formed frame since start",
            self.get(&self.mesh_plain_sessions_inbound_total),
        );
        series(
            "bloch_pos_mesh_plain_refused_total",
            "counter",
            "Connections refused under --mesh-security require because the peer did not speak the handshake",
            self.get(&self.mesh_plain_refused_total),
        );
        series(
            "bloch_pos_signer_verify_failures_total",
            "counter",
            "Signatures withheld because they failed verify-before-release; alert on any increase",
            self.get(&self.signer_verify_failures_total),
        );
        series(
            "bloch_pos_proposal_signature_failures_total",
            "counter",
            "Proposal slots lost because the proposer signature could not be produced",
            self.get(&self.proposal_signature_failures_total),
        );
        series(
            "bloch_pos_own_blocks_refused_total",
            "counter",
            "Own blocks refused by the real transition after signing (slot lost, never broadcast)",
            self.get(&self.own_blocks_refused_total),
        );
        series(
            "bloch_pos_proposal_build_deadline_total",
            "counter",
            "Proposals whose build exceeded its time budget and was cut short",
            self.get(&self.proposal_build_deadline_total),
        );
        out
    }

    /// The `/health` verdict: `(http_status, body)`. Pure function of the
    /// atomics and `now`, so every threshold below is testable without
    /// sleeping.
    ///
    /// R3 M-5: `stalled` used to be decided by `heartbeat_unix` alone, and
    /// that premise is false under RPC load (see [`HEALTH_STALE_SECS`]'s
    /// updated doc). It is now corroborated by slot progress — a real
    /// consensus signal a heavy query burst does not move — before 503 is
    /// served for anything but "never started at all":
    ///
    /// 1. `heartbeat_unix == 0`: never started a turn — booting/replaying.
    ///    Unchanged from before; this is the state the mute-replay incident
    ///    needed a `/health` for in the first place.
    /// 2. Otherwise, **stalled** requires BOTH: the head is more than
    ///    [`HEALTH_MAX_SLOT_LAG`] slots behind a wall-clock slot computed
    ///    LIVE from `genesis_unix`/`slot_secs` (not the stored `wall_slot`
    ///    gauge, which a truly wedged engine thread would freeze right
    ///    alongside the heartbeat and so could never show growing lag), AND
    ///    `last_applied_unix` — which only a real `apply_canonical`/`do_reorg`
    ///    moves, never a mere turn of the loop — is older than
    ///    [`HEALTH_STALE_SECS`]. A node merely busy draining RPC calls keeps
    ///    both of those fresh (or at worst mildly behind, within the slack)
    ///    even while its heartbeat momentarily lags; a node that has
    ///    genuinely wedged fails BOTH, and fails them by a growing margin the
    ///    longer it stays wedged, since `now_unix` keeps moving even when
    ///    nothing else does.
    /// 3. If `genesis_unix` was never configured (0) — a bare test registry
    ///    that only ever stamps `heartbeat_unix`, say — there is no
    ///    slot-progress data to corroborate with, so this falls back to the
    ///    OLD, heartbeat-only rule: exactly [`HEALTH_STALE_SECS`] alone.
    pub fn health(&self, now_unix: u64) -> (u16, String) {
        let hb = self.get(&self.heartbeat_unix);
        let (status, word) = if hb == 0 {
            // The slot loop has never run: booting/replaying. Not ready, and
            // says so — this is the endpoint the mute-replay incident needed.
            (503u16, "starting")
        } else if self.stalled(now_unix) {
            (503, "stalled")
        } else if self.get(&self.is_syncing) == 1 {
            // Alive but catching up: readiness probes should not route
            // queries here yet, but systemd must NOT restart it either —
            // 200 keeps liveness happy, the field tells readiness the truth.
            (200, "syncing")
        } else {
            (200, "ok")
        };
        let body = format!(
            "{{\"status\":\"{word}\",\"head_slot\":{},\"behind_by_slots\":{},\
             \"finalized_epoch\":{},\"peer_count\":{},\"is_syncing\":{},\
             \"validator_active\":{},\"heartbeat_age_secs\":{}}}",
            self.get(&self.head_slot),
            self.get(&self.behind_by_slots),
            self.get(&self.finalized_epoch),
            self.get(&self.peer_count),
            self.get(&self.is_syncing) == 1,
            self.get(&self.validator_active) == 1,
            if hb == 0 { now_unix } else { now_unix.saturating_sub(hb) },
        );
        (status, body)
    }

    /// The slot-progress-corroborated stall check described on
    /// [`NodeMetrics::health`]. Split out so each half is independently
    /// testable.
    fn stalled(&self, now_unix: u64) -> bool {
        let genesis = self.get(&self.genesis_unix);
        if genesis == 0 {
            // No slot-progress data was ever configured: fall back to the
            // pre-existing heartbeat-only rule so a bare test registry (or
            // any caller that only ever stamps `heartbeat_unix`) keeps its
            // old meaning exactly.
            return now_unix.saturating_sub(self.get(&self.heartbeat_unix)) > HEALTH_STALE_SECS;
        }
        let slot_secs = self.get(&self.slot_secs).max(1);
        // Computed LIVE from `now_unix` and the two boot-time constants —
        // deliberately NOT read from the `wall_slot` gauge, which a wedged
        // engine thread would freeze at the same instant it stops updating
        // `head_slot`, hiding the very lag this is meant to catch.
        // cannot divide by zero: slot_secs is `.max(1)` above.
        #[allow(clippy::arithmetic_side_effects)]
        let wall_now = now_unix.saturating_sub(genesis) / slot_secs;
        let behind_slots = wall_now.saturating_sub(self.get(&self.head_slot));
        let last_applied = self.get(&self.last_applied_unix);
        // Never applied anything: cannot be corroborated as healthy, so this
        // reads as maximally stale rather than as evidence of health — fail
        // closed, per the "no unwarranted trust in absent data" rule.
        let applied_age = if last_applied == 0 {
            u64::MAX
        } else {
            now_unix.saturating_sub(last_applied)
        };
        behind_slots > HEALTH_MAX_SLOT_LAG && applied_age > HEALTH_STALE_SECS
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Sample free bytes on the filesystem holding `path`. Unix-only (the fleet
/// is Linux; dev boxes are macOS — both have `statvfs`); 0 on error rather
/// than an error type, because a metric sampler must never take the node down.
pub fn fs_free_bytes(path: &std::path::Path) -> u64 {
    use std::os::unix::ffi::OsStrExt;
    let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return 0;
    };
    // SAFETY: statvfs writes into the zeroed struct we hand it and reads only
    // the NUL-terminated path; both live on this stack frame.
    unsafe {
        let mut vfs: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(cpath.as_ptr(), &mut vfs) == 0 {
            // f_bavail = blocks available to unprivileged users — the number
            // that matters, since the node does not run as root.
            (vfs.f_bavail as u64).saturating_mul(vfs.f_frsize as u64)
        } else {
            0
        }
    }
}

// ─── The HTTP server ────────────────────────────────────────────────────────

/// Serve `GET /health` and `GET /metrics` on `bind:port`. Same accept-thread
/// shape as `rpc::serve`; GET-only, no body read, so the request handling is
/// a fraction of the RPC's. Returns the bound address (port 0 supported, for
/// tests).
///
/// # Host
///
/// Requests must carry a `Host` the JSON-RPC listener would accept for the
/// same bind: a loopback literal or `localhost`, the literal `bind_addr`, or
/// a name on `BLOCH_RPC_HOST_ALLOWLIST` — the rule is `rpc::HostPolicy`
/// itself, not a copy. Without it a web page at an attacker-registered name
/// that resolves to this listener (DNS rebinding) could read `/metrics` and
/// `/health` through a victim's browser, because nothing here authenticates.
///
/// One addition, for `--allow-public-metrics` on a wildcard bind (`0.0.0.0`
/// or `::`): a wildcard is never a `Host` value, so there the IP literal of
/// the local address the connection actually arrived on is accepted too.
/// That keeps a scraper addressing the node by IP working, and a rebinding
/// page cannot use it: its `Host` is a name, not this machine's address. A
/// scraper that addresses the node by DNS name must be put on the allowlist.
pub fn serve(bind_addr: &str, port: u16, metrics: &'static NodeMetrics) -> std::io::Result<SocketAddr> {
    let token = bearer_token_from_env()
        .map_err(|why| std::io::Error::new(std::io::ErrorKind::InvalidInput, why))?;
    serve_with_token(bind_addr, port, metrics, token)
}

/// Path of a file holding the bearer token `/metrics` then requires
/// (`--metrics-token-file`): `Authorization: Bearer <token>`, which is what a
/// Prometheus `bearer_token_file` / `authorization.credentials_file` sends.
/// `/health` stays open: it is the liveness probe (see `serve_connection`).
/// Unset means no token, which is the default. Like the RPC API key this is
/// authentication, not encryption: the listener is plain HTTP.
pub(crate) const METRICS_TOKEN_FILE_ENV: &str = "BLOCH_METRICS_TOKEN_FILE";

/// SHA3-256 of the configured token, if one is configured.
pub(crate) fn bearer_token_from_env() -> Result<Option<[u8; 32]>, String> {
    match std::env::var(METRICS_TOKEN_FILE_ENV) {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{METRICS_TOKEN_FILE_ENV} is not valid UTF-8")),
        Ok(path) => {
            let text = crate::rpc::read_secret_file(&path, "metrics token")?;
            let token = crate::rpc::Access::parse_api_key(&text)
                .map_err(|why| why.replace("RPC API key", "metrics token"))?;
            Ok(Some(crate::rpc::Access::key_digest(token)))
        }
    }
}

/// The request's bearer credential: exactly one `Authorization` field whose
/// scheme is `Bearer`. Anything else (absent, repeated, another scheme) is
/// no credential.
fn bearer_credential(head: &str) -> Option<&str> {
    let mut found = None;
    for line in head.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else { continue };
        if name.eq_ignore_ascii_case("authorization") && found.replace(value.trim_matches([' ', '\t'])).is_some() {
            return None;
        }
    }
    let (scheme, credential) = found?.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| credential.trim_matches(' '))
}

/// [`serve`] with the token given rather than read from the environment.
fn serve_with_token(
    bind_addr: &str,
    port: u16,
    metrics: &'static NodeMetrics,
    token: Option<[u8; 32]>,
) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind((bind_addr, port))?;
    let local = listener.local_addr()?;
    let hosts = Arc::new(MetricsHosts {
        policy: crate::rpc::HostPolicy::new(bind_addr),
        wildcard_bind: bind_addr == "0.0.0.0" || bind_addr == "::",
        token,
    });
    let live = Arc::new(AtomicUsize::new(0));
    let ip_limits = Arc::new(crate::connection_limit::Limits::default());
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut sock) = conn else { continue };
            let Ok(address) = sock.peer_addr() else { continue };
            let Some(permit) = reserve_connection(address.ip(), &live, &ip_limits) else {
                // Preserve the existing small 503 response, but never let an
                // uncooperative saturated client block the accept thread
                // before worker socket timeouts are configured.
                let _ = sock.set_nonblocking(true);
                let _ = respond(&mut sock, 503, "text/plain", "too many connections");
                continue;
            };
            let hosts = Arc::clone(&hosts);
            thread::spawn(move || {
                let _permit = permit;
                serve_connection(&mut sock, metrics, &hosts);
            });
        }
    });
    Ok(local)
}

/// The `Host` rule for this listener: the RPC's policy, plus the wildcard-bind
/// case described on [`serve`].
struct MetricsHosts {
    policy: crate::rpc::HostPolicy,
    wildcard_bind: bool,
    /// SHA3-256 of the bearer token every request must carry, if configured.
    token: Option<[u8; 32]>,
}

impl MetricsHosts {
    /// `local` is the address this connection was accepted on.
    fn allows(&self, host: Option<&str>, local: Option<std::net::IpAddr>) -> bool {
        if self.policy.allows(host) {
            return true;
        }
        if !self.wildcard_bind {
            return false;
        }
        let named = host
            .and_then(crate::rpc::host_name_only)
            .and_then(|name| name.parse::<std::net::IpAddr>().ok());
        match (named, local) {
            // `to_canonical`: a dual-stack `::` listener reports an IPv4
            // peer's local address as `::ffff:a.b.c.d`.
            (Some(named), Some(local)) => named.to_canonical() == local.to_canonical(),
            _ => false,
        }
    }
}

/// The request's `Host`, or `Err` if it is sent more than once (two values
/// are two answers to "which name did you ask for", so neither is trusted).
fn host_header(head: &str) -> Result<Option<&str>, ()> {
    let mut host = None;
    for line in head.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else { continue };
        if name.eq_ignore_ascii_case("host") && host.replace(value.trim_matches([' ', '\t'])).is_some() {
            return Err(());
        }
    }
    Ok(host)
}

fn serve_connection(sock: &mut TcpStream, metrics: &NodeMetrics, hosts: &MetricsHosts) {
    let _ = sock.set_read_timeout(Some(IO_TIMEOUT));
    let _ = sock.set_write_timeout(Some(IO_TIMEOUT));

    // Read the request head, bounded. The body (there should be none on a
    // GET) is ignored: we answer and close.
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let Some(deadline) = std::time::Instant::now().checked_add(IO_TIMEOUT) else { return };
    let head_end = loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() { return; }
        if sock.set_read_timeout(Some(remaining)).is_err() { return; }
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > MAX_HEAD_BYTES {
            let _ = respond(sock, 431, "text/plain", "request header too large");
            return;
        }
        match sock.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };

    let head = String::from_utf8_lossy(&buf[..head_end]);
    let request_line = head.split("\r\n").next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let verb = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    if !verb.eq_ignore_ascii_case("GET") {
        let _ = respond(sock, 405, "text/plain", "GET only");
        return;
    }
    let local = sock.local_addr().ok().map(|a| a.ip());
    if !host_header(&head).is_ok_and(|host| hosts.allows(host, local)) {
        let _ = respond(
            sock,
            403,
            "text/plain",
            "Host does not match this server's bound address (or its configured allowlist); \
             set BLOCH_RPC_HOST_ALLOWLIST if this Host is expected",
        );
        return;
    }
    // Route on the path WITHOUT any query string.
    let path = path.split('?').next().unwrap_or("");
    // The token guards the metrics, not the liveness probe. `/health` is what
    // the shipped watchdog (`os/health-watchdog.nix`) and systemd-style probes
    // poll with a bare `curl -f`: behind the token every poll would read 401,
    // and the watchdog would restart a healthy validator every ten minutes
    // (audit of 2026-11-26). It answers one word and a status code.
    let is_health = matches!(path, "/health" | "/health/");
    if let Some(expected) = hosts.token.as_ref().filter(|_| !is_health) {
        let presented = bearer_credential(&head);
        if !presented.is_some_and(|credential| crate::rpc::Access::digest_matches(expected, credential)) {
            let _ = respond(sock, 401, "text/plain", "a valid Authorization: Bearer token is required");
            return;
        }
    }
    match path {
        "/health" | "/health/" => {
            let (status, body) = metrics.health(now_unix());
            let _ = respond(sock, status, "application/json", &body);
        }
        "/metrics" | "/metrics/" | "/" => {
            let _ = respond(
                sock,
                200,
                "text/plain; version=0.0.4; charset=utf-8",
                &metrics.render(),
            );
        }
        _ => {
            let _ = respond(sock, 404, "text/plain", "try /health or /metrics");
        }
    }
}

fn respond(sock: &mut TcpStream, status: u16, ctype: &str, body: &str) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    sock.write_all(head.as_bytes())?;
    sock.write_all(body.as_bytes())?;
    sock.flush()
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    /// P5: with a token configured, `/metrics` answers 401 unless the request
    /// carries exactly that bearer credential; `/health` stays open, because
    /// the watchdog and liveness probes poll it with a bare `curl -f` and a
    /// 401 there restarts a healthy validator; without a token nothing
    /// changes.
    #[test]
    fn bearer_token_guards_metrics_and_leaves_health_open() {
        use std::io::{Read as _, Write as _};
        static TOKEN_TEST_METRICS: super::NodeMetrics = super::NodeMetrics::new();
        const TOKEN: &str = "0123456789abcdef0123456789abcdef";
        let digest = crate::rpc::Access::key_digest(TOKEN);
        let guarded = super::serve_with_token("127.0.0.1", 0, &TOKEN_TEST_METRICS, Some(digest)).expect("bind");
        let open = super::serve_with_token("127.0.0.1", 0, &TOKEN_TEST_METRICS, None).expect("bind");
        let status = |addr: std::net::SocketAddr, path: &str, headers: &str| -> u16 {
            let mut sock = std::net::TcpStream::connect(addr).expect("connect");
            write!(sock, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{headers}\r\n").unwrap();
            let mut resp = String::new();
            sock.read_to_string(&mut resp).expect("read");
            resp.split(' ').nth(1).and_then(|s| s.parse().ok()).expect("status line")
        };
        let good = format!("Authorization: Bearer {TOKEN}\r\n");
        for path in ["/health", "/health/", "/health?x=1"] {
            // No credential, a wrong one, the right one: never 401.
            for headers in ["", "Authorization: Bearer wrong\r\n", good.as_str()] {
                assert_ne!(status(guarded, path, headers), 401, "{path} with {headers:?}");
            }
            assert_eq!(status(guarded, path, ""), status(open, path, ""), "{path}: the token changes nothing");
        }
        for path in ["/metrics", "/metrics/", "/", "/metrics?x=1", "/nothing-here"] {
            for bad in [
                String::new(),
                "Authorization: Bearer wrong\r\n".to_string(),
                format!("Authorization: Bearer {}\r\n", &TOKEN[..31]),
                format!("Authorization: Bearer {TOKEN}0\r\n"),
                format!("Authorization: Basic {TOKEN}\r\n"),
                format!("Authorization: {TOKEN}\r\n"),
                format!("{good}{good}"),
            ] {
                assert_eq!(status(guarded, path, &bad), 401, "{path} with {bad:?}");
            }
            assert_ne!(status(guarded, path, &good), 401, "{path}");
            assert_ne!(status(guarded, path, "authorization: bearer 0123456789abcdef0123456789abcdef\r\n"), 401);
            assert_ne!(status(open, path, ""), 401, "{path} without a configured token");
        }
        assert_eq!(status(guarded, "/metrics", &good), 200);
        assert_eq!(super::bearer_credential("GET / HTTP/1.1\r\nAuthorization: Bearer  abc \r\n"), Some("abc"));
        assert_eq!(super::bearer_credential("GET / HTTP/1.1\r\nHost: x\r\n"), None);
    }

    use super::*;

    #[test]
    fn connection_admission_is_per_ip_global_and_released_by_guard() {
        let live = Arc::new(AtomicUsize::new(0));
        let limits = Arc::new(crate::connection_limit::Limits::default());
        let crowded: IpAddr = "192.0.2.1".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        let mut held = Vec::new();

        for _ in 0..MAX_CONNECTIONS_PER_IP {
            held.push(reserve_connection(crowded, &live, &limits).expect("source has room"));
        }
        assert!(
            reserve_connection(mapped, &live, &limits).is_none(),
            "IPv4-mapped IPv6 must share the source cap",
        );
        assert!(
            reserve_connection("192.0.2.2".parse().unwrap(), &live, &limits).is_some(),
            "one source must not consume every metrics worker",
        );
        drop(held.pop());
        assert!(
            reserve_connection(crowded, &live, &limits).is_some(),
            "dropping a worker guard must restore that source's capacity",
        );
        drop(held);

        let live = Arc::new(AtomicUsize::new(0));
        let limits = Arc::new(crate::connection_limit::Limits::default());
        let mut all = Vec::new();
        for octet in 1..=MAX_CONNECTIONS {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, octet as u8));
            all.push(reserve_connection(ip, &live, &limits).expect("global budget has room"));
        }
        assert!(
            reserve_connection("203.0.113.1".parse().unwrap(), &live, &limits).is_none(),
            "distinct sources must still obey the global worker cap",
        );
        drop(all);
        assert_eq!(live.load(Ordering::SeqCst), 0);
        assert!(reserve_connection("203.0.113.1".parse().unwrap(), &live, &limits).is_some());
    }

    /// Mutation-style: an increment must be VISIBLE in the rendered text. If
    /// any `inc` call or the render line for the series is deleted, this
    /// fails.
    #[test]
    fn counter_increment_changes_render() {
        let m = NodeMetrics::new();
        assert!(m.render().contains("bloch_pos_store_append_failures_total 0"));
        NodeMetrics::inc(&m.store_append_failures_total);
        NodeMetrics::inc(&m.store_append_failures_total);
        let text = m.render();
        assert!(
            text.contains("bloch_pos_store_append_failures_total 2"),
            "increments not reflected: {text}"
        );
        // Every series the finding names must exist in the exposition.
        for name in [
            "bloch_pos_process_starts_total",   // OOM/restart
            "bloch_pos_validator_not_started_total",
            "bloch_pos_data_dir_fs_free_bytes", // disk-full
            "bloch_pos_finality_stalls_total",
            "bloch_pos_peer_count",
            "bloch_pos_behind_by_slots",
            "bloch_pos_epoch_advance_headroom_epochs",
            "bloch_pos_forkchoice_equivocators",
            "bloch_pos_forkchoice_equivocators_active",
            "bloch_pos_forkchoice_equivocator_active_stake_sat",
            "bloch_pos_is_syncing",
            // R3 metrics-gap follow-up: equivocations, the finality-latch
            // refusal counter, per-transport peer counts, the sealed-keystore
            // gauge and the parked-blocks gauge.
            "bloch_pos_equivocations_observed_total",
            "bloch_pos_finality_rewinds_refused_total",
            "bloch_pos_rejected_blocks_total",
            "bloch_pos_boundary_vote_drops_total",
            "bloch_pos_peer_count_devnet",
            "bloch_pos_peer_count_p2p",
            "bloch_pos_keystore_sealed",
            "bloch_pos_blocks_parked",
            "bloch_pos_unjudged_side_blocks",
            "bloch_pos_unjudged_side_block_bytes",
            "bloch_pos_unjudged_side_blocks_from_configured_peers",
            "bloch_pos_side_blocks_not_stored_no_room_total",
            "bloch_pos_side_blocks_not_stored_below_finality_total",
            "bloch_pos_side_blocks_removed_with_refused_ancestor_total",
            "bloch_pos_blocks_refused_for_vote_signature_length_total",
            "bloch_pos_side_blocks_not_stored_refused_id_total",
            "bloch_pos_blocks_not_held_on_refused_parent_total",
            "bloch_pos_side_blocks_not_stored_not_scheduled_total",
            "bloch_pos_side_blocks_not_run_source_allowance_total",
            "bloch_pos_validated_side_blocks",
            "bloch_pos_validated_side_block_bytes",
            "bloch_pos_last_applied_unix",
            "bloch_pos_net_queue_inflight",
            "bloch_pos_net_queue_bytes",
            "bloch_pos_net_shed_blocks_total",
            "bloch_pos_net_shed_attestations_total",
            "bloch_pos_net_shed_transactions_total",
            "bloch_pos_mesh_security_mode",
            "bloch_pos_mesh_sealed_sessions",
            "bloch_pos_mesh_sealed_sessions_total",
            "bloch_pos_mesh_plain_sessions_outbound",
            "bloch_pos_mesh_plain_sessions_outbound_total",
            "bloch_pos_mesh_plain_sessions_inbound",
            "bloch_pos_mesh_plain_sessions_inbound_total",
            "bloch_pos_mesh_plain_refused_total",
            "bloch_pos_signer_verify_failures_total",
            "bloch_pos_proposal_signature_failures_total",
            "bloch_pos_own_blocks_refused_total",
            "bloch_pos_proposal_build_deadline_total",
            "bloch_pos_rejection_logs_suppressed_total",
        ] {
            assert!(text.contains(name), "missing series {name}");
            assert!(text.contains(&format!("# TYPE {name}")), "missing TYPE for {name}");
        }
        assert!(
            text.contains(&format!(
                "bloch_pos_epoch_advance_headroom_epochs {}",
                bloch_pos_committee::params::MAX_EPOCH_ADVANCE,
            )),
            "the pre-slot-loop default must report full headroom, not a false zero alarm"
        );
    }

    /// The health verdict is a pure function of heartbeat age and sync state.
    #[test]
    fn health_verdicts() {
        let m = NodeMetrics::new();
        // Never heartbeaten: booting/replaying => 503 starting.
        let (s, body) = m.health(1_000_000);
        assert_eq!(s, 503);
        assert!(body.contains("\"status\":\"starting\""), "{body}");

        // Fresh heartbeat => 200 ok.
        NodeMetrics::set(&m.heartbeat_unix, 1_000_000);
        let (s, body) = m.health(1_000_000 + 5);
        assert_eq!(s, 200);
        assert!(body.contains("\"status\":\"ok\""), "{body}");

        // Fresh heartbeat but syncing => 200 syncing (liveness must not
        // restart a catching-up node).
        NodeMetrics::set(&m.is_syncing, 1);
        let (s, body) = m.health(1_000_000 + 5);
        assert_eq!(s, 200);
        assert!(body.contains("\"status\":\"syncing\""), "{body}");
        NodeMetrics::set(&m.is_syncing, 0);

        // Stale heartbeat => 503 stalled, even past the sync check. No
        // slot-progress data was ever configured on `m`, so this exercises
        // the heartbeat-only fallback (`genesis_unix == 0`) — unchanged from
        // before this fix.
        let (s, body) = m.health(1_000_000 + HEALTH_STALE_SECS + 1);
        assert_eq!(s, 503);
        assert!(body.contains("\"status\":\"stalled\""), "{body}");
    }

    /// R3 M-5: with slot-progress data configured, a stale heartbeat ALONE
    /// must NOT report `stalled` — this is the exact false positive the
    /// finding names ("`/health` reports `stalled` when the node is merely
    /// busy"): a heavy burst of RPC calls pauses the metrics-turn block (so
    /// `heartbeat_unix` goes stale) without the chain actually falling
    /// behind. Real slot lag AND a stale `last_applied_unix` together are
    /// what must flip it to `stalled` — either alone must not.
    #[test]
    fn health_does_not_stall_on_heartbeat_alone_when_slot_progress_is_fine() {
        let m = NodeMetrics::new();
        let genesis = 1_000_000u64;
        let slot_secs = 30u64;
        NodeMetrics::set(&m.genesis_unix, genesis);
        NodeMetrics::set(&m.slot_secs, slot_secs);

        // `now` is slot 100 by construction (genesis + 100*30s). The node is
        // caught up (head == wall slot) and applied a block 10s ago — both
        // fresh — but its heartbeat has NOT ticked in far longer than
        // HEALTH_STALE_SECS, simulating a long synchronous RPC burst that
        // blocked the metrics-turn block without stalling consensus.
        let now = genesis + 100 * slot_secs;
        NodeMetrics::set(&m.head_slot, 100);
        NodeMetrics::set(&m.last_applied_unix, now - 10);
        NodeMetrics::set(&m.heartbeat_unix, now - HEALTH_STALE_SECS - 1_000);

        let (s, body) = m.health(now);
        assert_eq!(s, 200, "a busy-but-progressing node must not be reported stalled: {body}");
        assert!(body.contains("\"status\":\"ok\""), "{body}");
    }

    /// R3 M-5, the other half: genuine lack of progress — the head is far
    /// behind the LIVE wall slot AND no block has been applied in a long
    /// time — must still report `stalled`, with a FRESH heartbeat, proving
    /// this is not merely "heartbeat-only, renamed": a node whose event loop
    /// is ticking (heartbeat fresh) but whose consensus has genuinely wedged
    /// is exactly the case slot-progress corroboration must still catch.
    #[test]
    fn health_stalls_on_genuine_slot_lag_even_with_fresh_heartbeat() {
        let m = NodeMetrics::new();
        let genesis = 1_000_000u64;
        let slot_secs = 30u64;
        NodeMetrics::set(&m.genesis_unix, genesis);
        NodeMetrics::set(&m.slot_secs, slot_secs);

        let now = genesis + 100 * slot_secs; // wall slot 100
        NodeMetrics::set(&m.head_slot, 10); // 90 slots behind — way past HEALTH_MAX_SLOT_LAG
        NodeMetrics::set(&m.last_applied_unix, now - 10 * 3600); // nothing applied in hours
        NodeMetrics::set(&m.heartbeat_unix, now); // heartbeat itself is perfectly fresh

        let (s, body) = m.health(now);
        assert_eq!(s, 503, "real, sustained slot lag must still be reported stalled: {body}");
        assert!(body.contains("\"status\":\"stalled\""), "{body}");
    }

    /// A truly wedged engine thread: every gauge the thread itself writes
    /// (`head_slot`, `wall_slot`, `last_applied_unix`, `heartbeat_unix`) froze
    /// at the moment it died. `health` must still detect this GROWING lag as
    /// real time passes, because it computes the current wall slot LIVE from
    /// `genesis_unix`/`slot_secs`+`now_unix` rather than trusting the frozen
    /// `wall_slot` gauge — a wedged thread cannot keep that gauge honest
    /// either, so trusting it would hide the exact failure this exists to
    /// catch.
    #[test]
    fn health_detects_a_wedged_engine_via_live_wall_clock() {
        let m = NodeMetrics::new();
        let genesis = 1_000_000u64;
        let slot_secs = 30u64;
        NodeMetrics::set(&m.genesis_unix, genesis);
        NodeMetrics::set(&m.slot_secs, slot_secs);

        // The thread died at slot 100, having JUST applied a block and
        // ticked its heartbeat.
        let died_at = genesis + 100 * slot_secs;
        NodeMetrics::set(&m.head_slot, 100);
        NodeMetrics::set(&m.last_applied_unix, died_at);
        NodeMetrics::set(&m.heartbeat_unix, died_at);
        // Right at the moment of death, nothing looks wrong yet.
        assert_eq!(m.health(died_at).0, 200, "must not be stalled at the instant of death");

        // An hour of real time passes. Every gauge above is still frozen —
        // nothing in this process touches them again — but `now_unix` has
        // moved, so the LIVE wall slot has moved with it while `head_slot`
        // has not.
        let (s, body) = m.health(died_at + 3600);
        assert_eq!(s, 503, "a wedged engine must eventually be detected: {body}");
        assert!(body.contains("\"status\":\"stalled\""), "{body}");
    }

    /// End to end over a real socket: /health answers, and a simulated
    /// incident (a store append failure) increments a counter that the next
    /// /metrics scrape reports. This is the acceptance test the finding asks
    /// for. Uses the process-global registry — the same one the node wires —
    /// and asserts on the DELTA so other tests sharing the static cannot
    /// break it.
    #[test]
    fn health_returns_and_counter_increments_over_http() {
        let addr = serve("127.0.0.1", 0, &NODE).expect("bind");

        let get = |path: &str| -> (u16, String) {
            let mut sock = TcpStream::connect(addr).expect("connect");
            // A Host this listener accepts: the loopback literal it is bound
            // to (RPC-7a; an arbitrary Host is refused, see the test below).
            write!(sock, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
            let mut resp = String::new();
            sock.read_to_string(&mut resp).expect("read");
            let status: u16 = resp
                .split(' ')
                .nth(1)
                .and_then(|s| s.parse().ok())
                .expect("status line");
            let body = resp
                .split("\r\n\r\n")
                .nth(1)
                .unwrap_or("")
                .to_string();
            (status, body)
        };

        // /health returns (503 starting here: no engine loop stamps the
        // global heartbeat inside a unit test).
        let (status, body) = get("/health");
        assert_eq!(status, 503);
        assert!(body.contains("\"status\":\"starting\""), "{body}");

        // And with a heartbeat it flips to 200 — proving the verdict is read
        // from the same registry the endpoint serves.
        NodeMetrics::set(&NODE.heartbeat_unix, now_unix());
        let (status, body) = get("/health");
        assert_eq!(status, 200, "{body}");

        let read_counter = |body: &str| -> u64 {
            body.lines()
                .find(|l| l.starts_with("bloch_pos_store_append_failures_total "))
                .and_then(|l| l.split(' ').nth(1))
                .and_then(|v| v.parse().ok())
                .expect("counter series present")
        };
        let before = read_counter(&get("/metrics").1);

        // Simulated incident: the exact call site engine.rs runs on a failed
        // block-log append.
        NodeMetrics::inc(&NODE.store_append_failures_total);

        let after = read_counter(&get("/metrics").1);
        assert_eq!(after, before + 1, "counter did not increment across scrape");

        // Unknown path and non-GET are refused, not misrouted.
        assert_eq!(get("/nope").0, 404);
        let mut sock = TcpStream::connect(addr).unwrap();
        write!(sock, "POST /metrics HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n").unwrap();
        let mut resp = String::new();
        sock.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 405"), "{resp}");
    }

    /// RPC-7a: `/metrics` and `/health` refuse a `Host` the JSON-RPC listener
    /// would refuse — the DNS-rebinding shape, where a browser reaches this
    /// loopback listener under a foreign name — and serve nothing with the
    /// refusal. A dedicated static registry so this cannot race the
    /// counter-delta test above.
    #[test]
    fn metrics_listener_refuses_a_foreign_host_header() {
        static HOSTS: NodeMetrics = NodeMetrics::new();
        let addr = serve("127.0.0.1", 0, &HOSTS).expect("bind");
        let port = addr.port();

        let status = |head: String| -> (u16, String) {
            let mut sock = TcpStream::connect(addr).expect("connect");
            sock.write_all(head.as_bytes()).unwrap();
            let mut resp = String::new();
            sock.read_to_string(&mut resp).expect("read");
            let status = resp.split(' ').nth(1).and_then(|s| s.parse().ok()).expect("status line");
            (status, resp)
        };
        let get = |path: &str, host: &str| status(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"));

        for path in ["/metrics", "/health", "/"] {
            for host in [
                "rebind.example".to_string(),
                format!("rebind.example:{port}"),
                "x".to_string(),
                "192.0.2.7".to_string(),
                "127.0.0.1.rebind.example".to_string(),
                "127.0.0.1:notaport".to_string(),
            ] {
                let (code, resp) = get(path, &host);
                assert_eq!(code, 403, "{path} with Host `{host}`: {resp}");
                assert!(!resp.contains("bloch_pos_"), "a refusal must not carry metrics: {resp}");
                assert!(!resp.contains("\"status\""), "a refusal must not carry health: {resp}");
            }
            // No Host at all, and two of them, are refused as well.
            assert_eq!(status(format!("GET {path} HTTP/1.0\r\n\r\n")).0, 403);
            assert_eq!(
                status(format!(
                    "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: rebind.example\r\n\r\n"
                ))
                .0,
                403
            );
        }

        // What a local scraper sends is still served.
        for host in [
            "127.0.0.1".to_string(),
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            format!("LOCALHOST:{port}"),
            format!("[::1]:{port}"),
        ] {
            let (code, resp) = get("/metrics", &host);
            assert_eq!(code, 200, "Host `{host}`: {resp}");
            assert_ne!(get("/health", &host).0, 403, "Host `{host}`");
        }
    }

    /// RPC-7a must leave `--allow-public-metrics` working: a literal bind
    /// accepts its own address, and a wildcard bind accepts the IP literal of
    /// the address the connection arrived on — and only that.
    #[test]
    fn metrics_host_rule_accepts_the_bound_address_when_public() {
        use std::net::IpAddr;
        let hosts = |bind: &str, extra: Option<&str>| MetricsHosts {
            policy: crate::rpc::HostPolicy::with_extra(bind, extra),
            wildcard_bind: bind == "0.0.0.0" || bind == "::",
            token: None,
        };
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());

        // Literal public bind: its own address, with or without a port.
        let literal = hosts("10.0.0.5", None);
        assert!(literal.allows(Some("10.0.0.5:9100"), ip("10.0.0.5")));
        assert!(literal.allows(Some("10.0.0.5"), ip("10.0.0.5")));
        assert!(!literal.allows(Some("node.example:9100"), ip("10.0.0.5")));
        assert!(!literal.allows(Some("10.0.0.6:9100"), ip("10.0.0.5")));
        assert!(!literal.allows(None, ip("10.0.0.5")));

        // Wildcard bind: the address the scraper actually connected to.
        let wildcard = hosts("0.0.0.0", None);
        assert!(wildcard.allows(Some("203.0.113.9:9100"), ip("203.0.113.9")));
        assert!(wildcard.allows(Some("127.0.0.1:9100"), ip("127.0.0.1")));
        assert!(!wildcard.allows(Some("203.0.113.10:9100"), ip("203.0.113.9")));
        assert!(!wildcard.allows(Some("node.example:9100"), ip("203.0.113.9")));
        assert!(!wildcard.allows(Some("0.0.0.0:9100"), ip("203.0.113.9")));
        assert!(!wildcard.allows(Some("203.0.113.9:9100"), None));
        assert!(!wildcard.allows(None, ip("203.0.113.9")));
        // Dual-stack `::` reports an IPv4 arrival as an IPv4-mapped address.
        let dual = hosts("::", None);
        assert!(dual.allows(Some("203.0.113.9:9100"), ip("::ffff:203.0.113.9")));
        assert!(dual.allows(Some("[2001:db8::7]:9100"), ip("2001:db8::7")));
        assert!(!dual.allows(Some("[2001:db8::8]:9100"), ip("2001:db8::7")));

        // A loopback bind gains nothing from the connection's address rule.
        let loopback = hosts("127.0.0.1", None);
        assert!(!loopback.allows(Some("203.0.113.9"), ip("203.0.113.9")));

        // A scraper that uses a DNS name goes on the same allowlist the RPC reads.
        let named = hosts("0.0.0.0", Some("node.example"));
        assert!(named.allows(Some("node.example:9100"), ip("203.0.113.9")));
    }

    /// R3 M-5's second half: `/health` and `/metrics` must be served off the
    /// accept thread so a slow scraper cannot stall accepts. A dedicated
    /// static registry (not the shared `NODE`) so this cannot race the
    /// counter-delta test above.
    ///
    /// A connection that never finishes sending its request head is held
    /// open by `serve_connection` — reading forever inside `IO_TIMEOUT` —
    /// with no bytes sent back. If the accept loop and connection handling
    /// shared one thread, that alone would stop this listener from ever
    /// accepting a second connection; `serve` spawns a thread per accepted
    /// connection specifically so it does not.
    #[test]
    fn a_slow_connection_does_not_stall_other_connections() {
        static SLOW_TEST_METRICS: NodeMetrics = NodeMetrics::new();
        let addr = serve("127.0.0.1", 0, &SLOW_TEST_METRICS).expect("bind");

        // The "slow scraper": connected, but never sends a complete request
        // head — `serve_connection` is left blocked reading it.
        let slow = TcpStream::connect(addr).expect("connect (slow)");

        // A second, well-behaved client must still be accepted and served
        // promptly, independent of the slow one.
        let mut fast = TcpStream::connect(addr).expect("connect (fast)");
        fast.set_read_timeout(Some(Duration::from_secs(2))).expect("set timeout");
        write!(fast, "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").expect("write request");
        let mut resp = String::new();
        fast.read_to_string(&mut resp)
            .expect("the fast connection must be served without waiting on the slow one");
        assert!(resp.starts_with("HTTP/1.1 "), "{resp}");

        drop(slow);
    }

    /// The sampler answers for a real path and never errors.
    #[test]
    fn fs_free_bytes_samples() {
        let free = fs_free_bytes(std::path::Path::new("/"));
        assert!(free > 0, "statvfs on / returned 0");
        assert_eq!(fs_free_bytes(std::path::Path::new("/nonexistent-zzz")), 0);
    }
}
