// SPDX-License-Identifier: AGPL-3.0-or-later

//! # Epoch lockup: outputs that may not be spent before a fixed epoch
//!
//! Owner decision 2026-12-03. Two classes of unspent output are refused as
//! transaction inputs until a fixed epoch (a cliff: nothing before it,
//! everything from it on), once [`params::EPOCH_LOCKUP_ACTIVATION_EPOCH`]
//! binds:
//!
//! 1. **Legacy outpoints.** Every unspent output Genesis-4 opened with from
//!    the Genesis-3 terminal snapshot (`carryover.tsv.gz`, 452,726 outpoints)
//!    that is still unspent. Cliff: 12 months after Genesis-4 epoch 0.
//! 2. **Listed scripts.** Every output owned by a listed key hash, whatever
//!    its outpoint and whenever it was created. Two entries today: a team
//!    allocation of 500,000,000 BLCH, cliff 24 months after epoch 0, and a
//!    wallet of the founder, listed at the founder's own request, with the
//!    cliff of the legacy class.
//!
//! The schedule is a compile-time constant per network ([`schedule_for`]),
//! like the L2 activation policy: only the Genesis-4 mainnet has one. Every
//! other network (devnets, tests without a rehearsal) is untouched.
//!
//! ## What the rule is, exactly
//!
//! An input `(txid, vout)` whose output commits to `script_hash` is refused
//! in a block of epoch `e` when the gate is active at `e` and
//! [`unlock_epoch_of`] returns an epoch greater than `e`. It applies to
//! every transaction class that consumes an output: both transfer formats,
//! funded validator deposits, funded delegation, L2 deposits, L2 data
//! availability, L2 withdrawal claims (their fee inputs) and rescue reveals.
//! A class left out would be a way around the cliff (stake and withdraw,
//! deposit to the L2 and withdraw, pay a fee and take the change).
//!
//! Nothing else changes. Locked outputs stay in the committed set with the
//! same leaf bytes, receive no marker, and keep their owner; the state root,
//! every wire format and every cache are byte-identical with and without the
//! rule. From the unlock epoch on the output is an ordinary output again.
//!
//! ## What the rule is not
//!
//! - It does not follow value. An output spent before the gate binds is
//!   gone, and what it paid is new, unlocked output (unless it pays a listed
//!   script). A holder who moves coins before the activation epoch is not
//!   locked afterwards. This is inherent to a lock adopted after the coins
//!   were issued liquid, and is why the activation epoch and the release
//!   that carries it matter.
//! - It is not a general time lock. There is no transaction that creates a
//!   locked output; the classes are fixed in this file and change only by
//!   another flag day.
//!
//! ## The legacy outpoint set
//!
//! Class 1 is defined by membership in a set of 452,726 outpoints. The set
//! is too large to be a constant, so this file pins its size and digest
//! ([`LegacyLockup`]) and the node hands the set over once per process
//! ([`install_legacy_outpoints`]), from the snapshot it already ingests and
//! checks against the genesis manifest at every boot. The install refuses
//! any set that does not match the pinned digest, so the rule remains a
//! function of constants: the data arrives at run time, its content cannot
//! vary.
//!
//! **Fail closed.** If the gate is active, the legacy cliff has not passed
//! and no set is installed, every input in *carried form* (the only form a
//! legacy outpoint has) is refused ([`Refusal::LegacySetUnavailable`]). A
//! process in that state rejects blocks its peers accept and stops
//! following the chain, visibly; the alternative is a process that accepts
//! spends its peers reject, which is a fork nobody notices. The node
//! refuses to start in that state.
//!
//! ## Interaction with the lattice emergency
//!
//! A rescue reveal sweeps every output of a key into one new output, which
//! would carry locked value out of both classes; it is therefore refused
//! while any swept output is locked. Since a sweep must be complete, a key
//! holding a locked output cannot be rescued before that output unlocks.
//! Its outputs cannot be spent in the meantime either (the emergency
//! freezes lattice-key spends), so nothing is exposed, but
//! `params::LATTICE_EMERGENCY_ACTIVATION_EPOCH` must not be armed while a
//! lockup is in force without revisiting this.

use sha3::{Digest, Sha3_256};
use std::sync::OnceLock;

use crate::params;

/// Epochs in one day: 32 slots of 30 seconds each.
pub const EPOCHS_PER_DAY: u64 = 86_400 / (params::SLOTS_PER_EPOCH * params::SLOT_DURATION_SECS);
const _: () = assert!(EPOCHS_PER_DAY == 90);
const _: () = assert!(EPOCHS_PER_DAY * params::SLOTS_PER_EPOCH * params::SLOT_DURATION_SECS == 86_400);

/// The Genesis-4 mainnet network domain: SHA3-256 of `genesis/mainnet.manifest`
/// (`CommittedState::admission_network_domain` on that network).
pub const MAINNET_NETWORK: [u8; 32] = [
    0xf4, 0x7d, 0x3e, 0x49, 0x8f, 0xf9, 0x78, 0xe3, 0x44, 0x71, 0xda, 0xff, 0xf5, 0xf9, 0x4f, 0xe1, 0x39, 0xfc, 0x3f,
    0xf4, 0x89, 0xb1, 0xa0, 0x0f, 0x46, 0x9c, 0x03, 0x02, 0x58, 0x31, 0x19, 0x66,
];

/// First epoch at which a legacy outpoint may be spent on mainnet.
///
/// Genesis-4 epoch 0 began 2026-08-13 21:31:19.962 UTC (`genesis_time_ms`
/// 1786656679962). Twelve calendar months later is 2027-08-13 at the same
/// instant: 365 days, 32,850 epochs.
pub const MAINNET_LEGACY_UNLOCK_EPOCH: u64 = 365 * EPOCHS_PER_DAY;
const _: () = assert!(MAINNET_LEGACY_UNLOCK_EPOCH == 32_850);

/// First epoch at which the listed team allocation may be spent on mainnet.
///
/// Twenty-four calendar months after epoch 0 is 2028-08-13 21:31:19.962 UTC:
/// 731 days (2028 is a leap year), 65,790 epochs.
pub const MAINNET_TEAM_ALLOCATION_UNLOCK_EPOCH: u64 = 731 * EPOCHS_PER_DAY;
const _: () = assert!(MAINNET_TEAM_ALLOCATION_UNLOCK_EPOCH == 65_790);

/// First epoch at which the listed founder wallet may be spent on mainnet.
///
/// The founder's own request (2026-12-03): the twelve-month cliff of the
/// legacy class, for a wallet that class does not reach because its outputs
/// were created on Genesis-4. A constant of its own, so that moving it is
/// one edit and a visible one.
pub const MAINNET_FOUNDER_WALLET_UNLOCK_EPOCH: u64 = MAINNET_LEGACY_UNLOCK_EPOCH;
const _: () = assert!(MAINNET_FOUNDER_WALLET_UNLOCK_EPOCH == 32_850);

/// Every output owned by one key hash is locked until `unlock_epoch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScriptLockup {
    /// `SHA3-256(public key)[..20]`: the payload of the key's `bloch1q…`
    /// address. Both output forms the key can open are covered: carried
    /// (these 20 bytes, then 12 zero bytes) and native (all 32 bytes of the
    /// same hash).
    pub key_hash20: [u8; 20],
    /// First epoch at which the outputs may be spent.
    pub unlock_epoch: u64,
}

/// The legacy outpoints are locked until `unlock_epoch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacyLockup {
    /// First epoch at which a legacy outpoint may be spent.
    pub unlock_epoch: u64,
    /// Size of the set [`install_legacy_outpoints`] accepts.
    pub outpoint_count: u64,
    /// [`LegacyOutpoints::digest`] of that set.
    pub outpoints_digest: [u8; 32],
}

/// The lockups of one network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    /// The network this schedule belongs to (its admission domain).
    pub network: [u8; 32],
    pub legacy: Option<LegacyLockup>,
    pub scripts: &'static [ScriptLockup],
}

/// The Genesis-4 mainnet schedule (owner decision 2026-12-03).
pub const MAINNET: Schedule = Schedule {
    network: MAINNET_NETWORK,
    legacy: Some(LegacyLockup {
        unlock_epoch: MAINNET_LEGACY_UNLOCK_EPOCH,
        // `carryover.tsv.gz`: 452,726 rows, one outpoint each
        // (`CARRYOVER-SNAPSHOT.md`). The digest is over the outpoints as the
        // node ingests them, the 38 rows with `vout = 16777216` included.
        // `bloch-pos-node/tests/epoch_lockup_mainnet.rs` recomputes both
        // from the file, through the node's own ingestion.
        outpoint_count: 452_726,
        outpoints_digest: [
            0x8c, 0xd7, 0x5b, 0x11, 0x48, 0x3c, 0x12, 0x77, 0xe4, 0x37, 0x9f, 0xae, 0x23, 0x66, 0x55, 0x08, 0x61,
            0xaa, 0xbf, 0x30, 0xfa, 0x43, 0xf6, 0xec, 0x76, 0xef, 0x62, 0x23, 0xbf, 0xc4, 0x49, 0xe2,
        ],
    }),
    scripts: &[
        // bloch1qdedb18711a1383fa11cd43624c4ee5653ef688b132218c79: a team
        // allocation of 500,000,000 BLCH (8 outputs at slot 323,047).
        ScriptLockup {
            key_hash20: [
                0xde, 0xdb, 0x18, 0x71, 0x1a, 0x13, 0x83, 0xfa, 0x11, 0xcd, 0x43, 0x62, 0x4c, 0x4e, 0xe5, 0x65, 0x3e,
                0xf6, 0x88, 0xb1,
            ],
            unlock_epoch: MAINNET_TEAM_ALLOCATION_UNLOCK_EPOCH,
        },
        // bloch1q21431f0b5eaa0a0ac7ed19ffcbaccdac15796072299aece0: a wallet
        // of the founder, listed at the founder's own request. It held
        // 8,219,999,998.99997833 BLCH in 40 outputs at slot 323,202, none
        // of them a carried outpoint, so the legacy class does not reach it.
        ScriptLockup {
            key_hash20: [
                0x21, 0x43, 0x1f, 0x0b, 0x5e, 0xaa, 0x0a, 0x0a, 0xc7, 0xed, 0x19, 0xff, 0xcb, 0xac, 0xcd, 0xac, 0x15,
                0x79, 0x60, 0x72,
            ],
            unlock_epoch: MAINNET_FOUNDER_WALLET_UNLOCK_EPOCH,
        },
    ],
};

/// A legacy cliff after a listed-script cliff would be a schedule nobody
/// decided; pinned so an edit to one constant is a decision about both.
const _: () = assert!(MAINNET_LEGACY_UNLOCK_EPOCH < MAINNET_TEAM_ALLOCATION_UNLOCK_EPOCH);

/// No listed cliff comes before the legacy cliff, so the legacy cliff is the
/// first one of the schedule: the gate assertion below compares against it.
const _: () = assert!(MAINNET_FOUNDER_WALLET_UNLOCK_EPOCH >= MAINNET_LEGACY_UNLOCK_EPOCH);

/// The gate is inert, or it binds before the first cliff (otherwise the
/// legacy class would never refuse anything and arming it would be a no-op
/// for that class that reads as a decision).
const _: () = assert!(gate_is_inert_or_below(params::EPOCH_LOCKUP_ACTIVATION_EPOCH, MAINNET_LEGACY_UNLOCK_EPOCH));

/// Through a function so the comparison is written once for any gate value
/// (inline, it is a constant comparison against `u64::MAX` while inert).
const fn gate_is_inert_or_below(gate: u64, limit: u64) -> bool {
    gate == u64::MAX || gate < limit
}

/// The schedule of the network bound to `network`, if it has one.
pub fn schedule_for(network: Option<[u8; 32]>) -> Option<Schedule> {
    let network = network?;
    #[cfg(test)]
    if let Some(s) = rehearsal::schedule(&network) {
        return Some(s);
    }
    (network == MAINNET.network).then_some(MAINNET)
}

/// Bytes of one outpoint in a [`LegacyOutpoints`] key: the transaction id,
/// then the output index big-endian, so byte order is `(txid, vout)` order.
pub const OUTPOINT_KEY_BYTES: usize = 36;

fn outpoint_key(txid: &[u8; 32], vout: u32) -> [u8; OUTPOINT_KEY_BYTES] {
    let mut key = [0u8; OUTPOINT_KEY_BYTES];
    key[..32].copy_from_slice(txid);
    key[32..].copy_from_slice(&vout.to_be_bytes());
    key
}

/// A set of outpoints: sorted, distinct, immutable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyOutpoints {
    keys: Box<[[u8; OUTPOINT_KEY_BYTES]]>,
}

impl LegacyOutpoints {
    /// Build the set. `Err` carries one outpoint that appears twice.
    pub fn new(outpoints: impl IntoIterator<Item = ([u8; 32], u32)>) -> Result<Self, ([u8; 32], u32)> {
        let mut keys: Vec<[u8; OUTPOINT_KEY_BYTES]> = outpoints.into_iter().map(|(t, v)| outpoint_key(&t, v)).collect();
        keys.sort_unstable();
        for pair in keys.windows(2) {
            if pair[0] == pair[1] {
                let mut txid = [0u8; 32];
                txid.copy_from_slice(&pair[0][..32]);
                let vout = u32::from_be_bytes([pair[0][32], pair[0][33], pair[0][34], pair[0][35]]);
                return Err((txid, vout));
            }
        }
        Ok(Self { keys: keys.into_boxed_slice() })
    }

    pub fn len(&self) -> u64 {
        self.keys.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn contains(&self, txid: &[u8; 32], vout: u32) -> bool {
        self.keys.binary_search(&outpoint_key(txid, vout)).is_ok()
    }

    /// SHA3-256 over the keys in order. One set has one digest: the keys are
    /// fixed-width, sorted and distinct.
    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        for key in self.keys.iter() {
            h.update(key);
        }
        h.finalize().into()
    }
}

/// The mainnet legacy set, handed over once per process.
static MAINNET_LEGACY: OnceLock<LegacyOutpoints> = OnceLock::new();

/// Why [`install_legacy_outpoints`] refused a set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallError {
    /// The network has no legacy lockup: there is nothing to install.
    NoLegacyLockup,
    /// An outpoint appears twice.
    DuplicateOutpoint { txid: [u8; 32], vout: u32 },
    /// The set is not the one this build pins.
    Mismatch { expected_count: u64, found_count: u64, expected_digest: [u8; 32], found_digest: [u8; 32] },
}

impl core::fmt::Display for InstallError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }
        match self {
            Self::NoLegacyLockup => write!(f, "this network has no legacy lockup"),
            Self::DuplicateOutpoint { txid, vout } => {
                write!(f, "legacy outpoint {}:{vout} appears twice", hex(txid))
            }
            Self::Mismatch { expected_count, found_count, expected_digest, found_digest } => write!(
                f,
                "the legacy outpoint set is not the one this build pins: {found_count} outpoints with digest {}, \
                 expected {expected_count} with digest {}",
                hex(found_digest),
                hex(expected_digest),
            ),
        }
    }
}

/// Hand the legacy outpoint set of `network` to the consensus rule.
///
/// Called by the node at boot with the outpoints of the carryover snapshot
/// it has just checked against the genesis manifest. Accepts exactly the set
/// the schedule pins (size and digest) and nothing else. Idempotent: a
/// second call with the same set is accepted and changes nothing.
pub fn install_legacy_outpoints(
    network: [u8; 32],
    outpoints: impl IntoIterator<Item = ([u8; 32], u32)>,
) -> Result<(), InstallError> {
    let pinned = schedule_for(Some(network)).and_then(|s| s.legacy).ok_or(InstallError::NoLegacyLockup)?;
    let set = LegacyOutpoints::new(outpoints).map_err(|(txid, vout)| InstallError::DuplicateOutpoint { txid, vout })?;
    let (count, digest) = (set.len(), set.digest());
    if count != pinned.outpoint_count || digest != pinned.outpoints_digest {
        return Err(InstallError::Mismatch {
            expected_count: pinned.outpoint_count,
            found_count: count,
            expected_digest: pinned.outpoints_digest,
            found_digest: digest,
        });
    }
    #[cfg(test)]
    if rehearsal::accept_install(&network, &set) {
        return Ok(());
    }
    // Only the mainnet schedule exists outside tests, and its set is the one
    // just verified against the pinned digest: a set already in place is
    // equal to this one.
    let _ = MAINNET_LEGACY.set(set);
    Ok(())
}

/// Whether the legacy set of `network` is in place (or not needed).
pub fn legacy_outpoints_ready(network: Option<[u8; 32]>) -> bool {
    match schedule_for(network) {
        Some(Schedule { legacy: Some(_), network, .. }) => with_legacy_set(&network, |set| set.is_some()),
        _ => true,
    }
}

fn with_legacy_set<T>(network: &[u8; 32], f: impl FnOnce(Option<&LegacyOutpoints>) -> T) -> T {
    #[cfg(test)]
    if rehearsal::schedule(network).is_some() {
        return rehearsal::with_set(f);
    }
    if *network == MAINNET.network {
        f(MAINNET_LEGACY.get())
    } else {
        f(None)
    }
}

/// An output whose last 12 script-hash bytes are zero: the form of every
/// carried Genesis-3 output (`transition::owns`).
fn carried_form(script_hash: &[u8; 32]) -> bool {
    script_hash[20..] == [0u8; 12]
}

/// What [`lock_of`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lock {
    /// Locked until this epoch (the later one when both classes apply).
    Until(u64),
    /// The network has a legacy lockup, no set is installed, and the output
    /// is in carried form: it may be a legacy outpoint and nothing here can
    /// tell. Treated as locked until the legacy cliff (fail closed).
    LegacySetUnavailable(u64),
}

impl Lock {
    pub const fn unlock_epoch(self) -> u64 {
        match self {
            Self::Until(e) | Self::LegacySetUnavailable(e) => e,
        }
    }
}

/// The lock on an output, if the schedule of `network` names it. Independent
/// of the activation gate and of the current epoch: this is what the
/// schedule says, not whether it is in force.
pub fn lock_of(network: Option<[u8; 32]>, txid: &[u8; 32], vout: u32, script_hash: &[u8; 32]) -> Option<Lock> {
    let schedule = schedule_for(network)?;
    let script = schedule
        .scripts
        .iter()
        .filter(|l| script_hash[..20] == l.key_hash20)
        .map(|l| l.unlock_epoch)
        .max();
    let legacy = schedule.legacy.and_then(|l| {
        with_legacy_set(&schedule.network, |set| match set {
            Some(set) => set.contains(txid, vout).then_some(Lock::Until(l.unlock_epoch)),
            None => carried_form(script_hash).then_some(Lock::LegacySetUnavailable(l.unlock_epoch)),
        })
    });
    match (script, legacy) {
        (None, legacy) => legacy,
        (Some(s), None) => Some(Lock::Until(s)),
        // Both apply: the later epoch decides. A missing set stays visible
        // only while it is what decides.
        (Some(s), Some(Lock::Until(l))) => Some(Lock::Until(s.max(l))),
        (Some(s), Some(Lock::LegacySetUnavailable(l))) => {
            Some(if s >= l { Lock::Until(s) } else { Lock::LegacySetUnavailable(l) })
        }
    }
}

/// The unlock epoch of an output the schedule of `network` names.
pub fn unlock_epoch_of(network: Option<[u8; 32]>, txid: &[u8; 32], vout: u32, script_hash: &[u8; 32]) -> Option<u64> {
    lock_of(network, txid, vout, script_hash).map(Lock::unlock_epoch)
}

/// Why an input is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Locked until `unlock_epoch`.
    Locked { unlock_epoch: u64 },
    /// See [`Lock::LegacySetUnavailable`].
    LegacySetUnavailable,
}

/// THE RULE. `Some` when the output may not be spent in a block of `epoch`.
///
/// Inert below `params::EPOCH_LOCKUP_ACTIVATION_EPOCH`; a cliff above it:
/// refused while `epoch < unlock_epoch`, an ordinary output from then on.
pub fn spend_refused(
    network: Option<[u8; 32]>,
    epoch: u64,
    txid: &[u8; 32],
    vout: u32,
    script_hash: &[u8; 32],
) -> Option<Refusal> {
    if !params::epoch_lockup_active(epoch) {
        return None;
    }
    refused_before_unlock(network, epoch, txid, vout, script_hash)
}

/// [`spend_refused`] under a gate the caller names instead of the shipped
/// `params::EPOCH_LOCKUP_ACTIVATION_EPOCH`. Consensus never calls this; it
/// exists so the node-side fronts of the rule (the mempool door, the RPC
/// projection) share the comparison below instead of copying it, and can be
/// tested under a gate other than the shipped one.
pub fn spend_refused_under(
    gate_epoch: u64,
    network: Option<[u8; 32]>,
    epoch: u64,
    txid: &[u8; 32],
    vout: u32,
    script_hash: &[u8; 32],
) -> Option<Refusal> {
    if !params::epoch_gate_active(epoch, gate_epoch) {
        return None;
    }
    refused_before_unlock(network, epoch, txid, vout, script_hash)
}

/// The cliff itself, gate aside: refused while `epoch < unlock_epoch`.
fn refused_before_unlock(
    network: Option<[u8; 32]>,
    epoch: u64,
    txid: &[u8; 32],
    vout: u32,
    script_hash: &[u8; 32],
) -> Option<Refusal> {
    match lock_of(network, txid, vout, script_hash)? {
        Lock::Until(unlock_epoch) if epoch < unlock_epoch => Some(Refusal::Locked { unlock_epoch }),
        Lock::LegacySetUnavailable(unlock_epoch) if epoch < unlock_epoch => Some(Refusal::LegacySetUnavailable),
        _ => None,
    }
}

/// Test-only schedule and legacy set for the current thread, so a test can
/// exercise the rule on a network of its own without touching the process
/// state the mainnet set lives in.
#[cfg(test)]
pub(crate) mod rehearsal {
    use super::{LegacyLockup, LegacyOutpoints, Schedule, ScriptLockup};
    use std::cell::RefCell;

    struct Active {
        schedule: Schedule,
        set: Option<LegacyOutpoints>,
    }

    thread_local! { static ACTIVE: RefCell<Option<Active>> = const { RefCell::new(None) }; }

    pub fn schedule(network: &[u8; 32]) -> Option<Schedule> {
        ACTIVE.with(|a| a.borrow().as_ref().map(|a| a.schedule).filter(|s| s.network == *network))
    }

    pub fn with_set<T>(f: impl FnOnce(Option<&LegacyOutpoints>) -> T) -> T {
        ACTIVE.with(|a| f(a.borrow().as_ref().and_then(|a| a.set.as_ref())))
    }

    /// Take an install for the rehearsed network; `false` when `network` is
    /// not the rehearsed one.
    pub fn accept_install(network: &[u8; 32], set: &LegacyOutpoints) -> bool {
        ACTIVE.with(|a| match a.borrow_mut().as_mut() {
            Some(active) if active.schedule.network == *network => {
                active.set = Some(set.clone());
                true
            }
            _ => false,
        })
    }

    /// Rehearse `scripts` and, when `legacy` is given, a legacy lockup of
    /// those outpoints until the given epoch. With `install` false the set
    /// is pinned but not installed (the fail-closed state).
    pub fn open(
        network: [u8; 32],
        legacy: Option<(u64, Vec<([u8; 32], u32)>)>,
        install: bool,
        scripts: Vec<ScriptLockup>,
    ) -> impl Drop {
        struct Restore(Option<Active>);
        impl Drop for Restore {
            fn drop(&mut self) {
                ACTIVE.with(|a| *a.borrow_mut() = self.0.take());
            }
        }
        let set = legacy.as_ref().map(|(_, points)| LegacyOutpoints::new(points.iter().copied()).expect("distinct"));
        let schedule = Schedule {
            network,
            legacy: legacy.as_ref().zip(set.as_ref()).map(|((unlock_epoch, _), set)| LegacyLockup {
                unlock_epoch: *unlock_epoch,
                outpoint_count: set.len(),
                outpoints_digest: set.digest(),
            }),
            // Leaked on purpose: a `Schedule` holds `&'static` scripts, and a
            // test's list lives for a few bytes per test.
            scripts: Box::leak(scripts.into_boxed_slice()),
        };
        let active = Active { schedule, set: if install { set } else { None } };
        Restore(ACTIVE.with(|a| a.borrow_mut().replace(active)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: [u8; 32] = [0x4E; 32];
    const OTHER_NET: [u8; 32] = [0x4F; 32];
    const TEAM: [u8; 20] = [0x7A; 20];

    fn carried(key_hash20: [u8; 20]) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[..20].copy_from_slice(&key_hash20);
        s
    }

    fn native(key_hash20: [u8; 20]) -> [u8; 32] {
        let mut s = [0xC3u8; 32];
        s[..20].copy_from_slice(&key_hash20);
        s
    }

    fn txid(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn the_mainnet_schedule_is_the_owner_decision() {
        assert_eq!(MAINNET.legacy.unwrap().unlock_epoch, 32_850);
        assert_eq!(MAINNET.legacy.unwrap().outpoint_count, 452_726);
        assert_eq!(MAINNET.scripts.len(), 2);
        assert_eq!(MAINNET.scripts[0].unlock_epoch, 65_790);
        assert_eq!(MAINNET.scripts[1].unlock_epoch, 32_850);
        assert_ne!(MAINNET.scripts[0].key_hash20, MAINNET.scripts[1].key_hash20);
        // bloch1qdedb18711a1383fa11cd43624c4ee5653ef688b132218c79: prefix,
        // 20-byte key hash, 4-byte checksum SHA3-256(SHA3-256(hash))[..4].
        let hash = MAINNET.scripts[0].key_hash20;
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "dedb18711a1383fa11cd43624c4ee5653ef688b1");
        let check: [u8; 32] = Sha3_256::digest(Sha3_256::digest(hash)).into();
        assert_eq!(check[..4], [0x32, 0x21, 0x8c, 0x79]);
        // bloch1q21431f0b5eaa0a0ac7ed19ffcbaccdac15796072299aece0, the same way.
        let hash = MAINNET.scripts[1].key_hash20;
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "21431f0b5eaa0a0ac7ed19ffcbaccdac15796072");
        let check: [u8; 32] = Sha3_256::digest(Sha3_256::digest(hash)).into();
        assert_eq!(check[..4], [0x29, 0x9a, 0xec, 0xe0]);
    }

    /// The listed founder wallet through the rule: every output of the key,
    /// either form, any outpoint, until the twelve-month cliff and not after.
    #[test]
    fn the_listed_founder_wallet_is_held_until_the_twelve_month_cliff() {
        let key = MAINNET.scripts[1].key_hash20;
        for script in [carried(key), native(key)] {
            assert_eq!(lock_of(Some(MAINNET_NETWORK), &txid(7), 3, &script), Some(Lock::Until(32_850)));
            // Under a gate at 11,030: free below the gate, refused from it
            // to the last epoch before the cliff, free from the cliff.
            for (epoch, refused) in [(11_029, false), (11_030, true), (32_849, true), (32_850, false), (65_790, false)] {
                assert_eq!(
                    spend_refused_under(11_030, Some(MAINNET_NETWORK), epoch, &txid(7), 3, &script),
                    refused.then_some(Refusal::Locked { unlock_epoch: 32_850 }),
                    "epoch {epoch}"
                );
            }
        }
        // The same key on another network, and a key one bit away, are free.
        assert_eq!(lock_of(Some(NET), &txid(7), 3, &native(key)), None);
        let mut neighbour = key;
        neighbour[19] ^= 1;
        assert_eq!(lock_of(Some(MAINNET_NETWORK), &txid(7), 3, &native(neighbour)), None);
    }

    /// The cliffs as calendar instants: epoch 0 at `genesis_time_ms`
    /// 1786656679962 (2026-08-13 21:31:19.962 UTC), 960 s per epoch.
    #[test]
    fn the_mainnet_cliffs_are_twelve_and_twenty_four_calendar_months_after_genesis() {
        const GENESIS_MS: u64 = 1_786_656_679_962;
        let epoch_ms = params::SLOTS_PER_EPOCH * params::SLOT_DURATION_SECS * 1_000;
        // 2027-08-13 and 2028-08-13 at 21:31:19.962 UTC, as Unix milliseconds:
        // 365 and 731 days after genesis (2028-02-29 falls in the second year).
        let twelve_months_ms = GENESIS_MS + 365 * 86_400_000;
        let twenty_four_months_ms = GENESIS_MS + 731 * 86_400_000;
        assert_eq!(twelve_months_ms, 1_818_192_679_962);
        assert_eq!(twenty_four_months_ms, 1_849_815_079_962);
        assert_eq!(GENESIS_MS + MAINNET_LEGACY_UNLOCK_EPOCH * epoch_ms, twelve_months_ms);
        assert_eq!(GENESIS_MS + MAINNET_TEAM_ALLOCATION_UNLOCK_EPOCH * epoch_ms, twenty_four_months_ms);
        assert_eq!(GENESIS_MS + MAINNET_FOUNDER_WALLET_UNLOCK_EPOCH * epoch_ms, twelve_months_ms);
    }

    #[test]
    fn only_the_mainnet_network_has_a_schedule() {
        assert_eq!(schedule_for(Some(MAINNET_NETWORK)), Some(MAINNET));
        assert_eq!(schedule_for(Some(NET)), None);
        assert_eq!(schedule_for(None), None);
        assert_eq!(lock_of(Some(NET), &txid(1), 0, &carried(MAINNET.scripts[0].key_hash20)), None);
        assert_eq!(lock_of(None, &txid(1), 0, &carried(MAINNET.scripts[0].key_hash20)), None);
    }

    /// The shipped gate (owner decision 2026-12-04): epoch 10,440, which
    /// begins 2026-12-07 21:31:19 UTC. Moving it is a release decision.
    /// Native-form outputs, so only the listed-key class can hold them.
    #[test]
    fn the_shipped_gate_binds_at_epoch_10440() {
        assert_eq!(params::EPOCH_LOCKUP_ACTIVATION_EPOCH, 10_440);
        // 116 days after epoch 0, at the time of day of genesis.
        assert_eq!(params::EPOCH_LOCKUP_ACTIVATION_EPOCH, 116 * EPOCHS_PER_DAY);
        // After the flag day of epoch 10,400, so each boundary reads on its
        // own. A test, not a compile-time assertion: see the constant.
        assert!(params::EPOCH_LOCKUP_ACTIVATION_EPOCH > params::FLAG_DAY_E10400);
        assert_eq!(params::EPOCH_LOCKUP_ACTIVATION_EPOCH - params::FLAG_DAY_E10400, 40);
        let team = native(MAINNET.scripts[0].key_hash20);
        let founder = native(MAINNET.scripts[1].key_hash20);
        for (epoch, team_held, founder_held) in [
            (0, false, false),
            (10_400, false, false),
            (10_439, false, false),
            (10_440, true, true),
            (32_849, true, true),
            (32_850, true, false),
            (65_789, true, false),
            (65_790, false, false),
            (u64::MAX, false, false),
        ] {
            assert_eq!(
                spend_refused(Some(MAINNET_NETWORK), epoch, &txid(1), 0, &team),
                team_held.then_some(Refusal::Locked { unlock_epoch: 65_790 }),
                "team allocation at epoch {epoch}"
            );
            assert_eq!(
                spend_refused(Some(MAINNET_NETWORK), epoch, &txid(1), 0, &founder),
                founder_held.then_some(Refusal::Locked { unlock_epoch: 32_850 }),
                "founder wallet at epoch {epoch}"
            );
        }
        // No other network has a schedule, whatever the gate.
        assert_eq!(spend_refused(Some(NET), 10_440, &txid(1), 0, &team), None);
        assert_eq!(spend_refused(None, 10_440, &txid(1), 0, &team), None);
    }

    /// A transaction class that consumes an output without asking the lockup
    /// is a way around the cliff. Every production site that removes an
    /// output from the committed set is in a file that asks once per such
    /// site, and the number of sites is pinned: a ninth class comes here
    /// first, adds its check and its test, and then moves the number.
    #[test]
    fn every_site_that_consumes_an_output_asks_the_lockup() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = vec![root.clone()];
        let (mut files, mut sites) = (0, 0);
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("the crate sources are readable") {
                let path = entry.expect("directory entry").path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if !name.ends_with(".rs")
                    || name == "tests.rs"
                    || name.ends_with("_tests.rs")
                    || name.ends_with("_fixtures.rs")
                {
                    continue;
                }
                files += 1;
                let source = std::fs::read_to_string(&path).expect("utf-8 source");
                // `transition.rs` carries its unit tests inline, after this line.
                let production = source.split("\n#[cfg(test)]\nmod tests {").next().unwrap_or("");
                let removes = production.matches("eutxos.remove(").count();
                let asks = production.matches("self.input_locked(").count();
                assert_eq!(
                    removes,
                    asks,
                    "{}: {removes} site(s) remove an output from the committed set and {asks} ask the epoch lockup",
                    path.display()
                );
                sites += removes;
            }
        }
        assert!(files > 20, "found {files} source files under {}: this test cannot pass by reading nothing", root.display());
        assert_eq!(sites, 8, "the transaction classes that consume an output (docs/EPOCH-LOCKUP.md section 2)");
    }

    /// The named-gate form is the same rule: equal to `spend_refused` under
    /// the rehearsal gate at every boundary, and silent under an inert gate.
    #[test]
    fn the_named_gate_form_agrees_with_the_rule() {
        let _schedule =
            rehearsal::open(NET, None, false, vec![ScriptLockup { key_hash20: TEAM, unlock_epoch: 500 }]);
        let _gate = params::epoch_lockup_rehearsal::open_at(100);
        let script = carried(TEAM);
        for epoch in [0, 99, 100, 101, 499, 500, 501, u64::MAX - 1, u64::MAX] {
            assert_eq!(
                spend_refused_under(100, Some(NET), epoch, &txid(1), 0, &script),
                spend_refused(Some(NET), epoch, &txid(1), 0, &script),
                "epoch {epoch}"
            );
            assert_eq!(spend_refused_under(u64::MAX, Some(NET), epoch, &txid(1), 0, &script), None);
        }
        assert_eq!(spend_refused_under(100, Some(NET), 499, &txid(1), 0, &script), Some(Refusal::Locked { unlock_epoch: 500 }));
        assert_eq!(spend_refused_under(100, Some(NET), 500, &txid(1), 0, &script), None);
    }

    #[test]
    fn a_listed_script_is_locked_in_both_output_forms_until_its_epoch() {
        let _schedule =
            rehearsal::open(NET, None, false, vec![ScriptLockup { key_hash20: TEAM, unlock_epoch: 500 }]);
        let _gate = params::epoch_lockup_rehearsal::open_at(100);
        for script in [carried(TEAM), native(TEAM)] {
            assert_eq!(lock_of(Some(NET), &txid(1), 0, &script), Some(Lock::Until(500)));
            // Below the gate: not in force.
            assert_eq!(spend_refused(Some(NET), 99, &txid(1), 0, &script), None);
            // From the gate to the last locked epoch.
            for epoch in [100, 101, 499] {
                assert_eq!(
                    spend_refused(Some(NET), epoch, &txid(1), 0, &script),
                    Some(Refusal::Locked { unlock_epoch: 500 })
                );
            }
            // A cliff: free at the unlock epoch and after it.
            for epoch in [500, 501, u64::MAX - 1] {
                assert_eq!(spend_refused(Some(NET), epoch, &txid(1), 0, &script), None);
            }
        }
        // One byte off in the 20-byte prefix is another key.
        let mut neighbour = TEAM;
        neighbour[19] ^= 1;
        assert_eq!(spend_refused(Some(NET), 100, &txid(1), 0, &carried(neighbour)), None);
        // Another network is not touched.
        assert_eq!(spend_refused(Some(OTHER_NET), 100, &txid(1), 0, &carried(TEAM)), None);
        assert_eq!(spend_refused(None, 100, &txid(1), 0, &carried(TEAM)), None);
    }

    #[test]
    fn a_legacy_outpoint_is_locked_by_outpoint_not_by_script() {
        let holder = carried([0x11; 20]);
        let _schedule = rehearsal::open(NET, Some((300, vec![(txid(1), 0), (txid(2), 16_777_216)])), true, vec![]);
        let _gate = params::epoch_lockup_rehearsal::open_at(100);
        assert!(legacy_outpoints_ready(Some(NET)));
        assert_eq!(spend_refused(Some(NET), 100, &txid(1), 0, &holder), Some(Refusal::Locked { unlock_epoch: 300 }));
        assert_eq!(
            spend_refused(Some(NET), 299, &txid(2), 16_777_216, &holder),
            Some(Refusal::Locked { unlock_epoch: 300 })
        );
        assert_eq!(spend_refused(Some(NET), 300, &txid(1), 0, &holder), None);
        // The same holder's other outputs are free: another index of a
        // listed transaction, and an output created after genesis.
        assert_eq!(spend_refused(Some(NET), 100, &txid(1), 1, &holder), None);
        assert_eq!(spend_refused(Some(NET), 100, &txid(2), 0, &holder), None);
        assert_eq!(spend_refused(Some(NET), 100, &txid(3), 0, &holder), None);
    }

    #[test]
    fn both_classes_on_one_output_lock_it_until_the_later_epoch() {
        let _schedule = rehearsal::open(
            NET,
            Some((300, vec![(txid(1), 0), (txid(2), 0)])),
            true,
            vec![
                ScriptLockup { key_hash20: TEAM, unlock_epoch: 500 },
                ScriptLockup { key_hash20: [0x22; 20], unlock_epoch: 200 },
            ],
        );
        let _gate = params::epoch_lockup_rehearsal::open_at(100);
        assert_eq!(lock_of(Some(NET), &txid(1), 0, &carried(TEAM)), Some(Lock::Until(500)));
        assert_eq!(lock_of(Some(NET), &txid(2), 0, &carried([0x22; 20])), Some(Lock::Until(300)));
        assert_eq!(unlock_epoch_of(Some(NET), &txid(9), 0, &carried([0x22; 20])), Some(200));
        assert_eq!(spend_refused(Some(NET), 250, &txid(2), 0, &carried([0x22; 20])), Some(Refusal::Locked { unlock_epoch: 300 }));
        assert_eq!(spend_refused(Some(NET), 250, &txid(9), 0, &carried([0x22; 20])), None);
    }

    #[test]
    fn without_the_set_carried_outputs_are_refused_until_the_legacy_cliff() {
        let _schedule = rehearsal::open(
            NET,
            Some((300, vec![(txid(1), 0)])),
            false,
            vec![ScriptLockup { key_hash20: TEAM, unlock_epoch: 500 }],
        );
        let _gate = params::epoch_lockup_rehearsal::open_at(100);
        assert!(!legacy_outpoints_ready(Some(NET)));
        let holder = carried([0x11; 20]);
        // Any carried-form output, listed or not: nothing can tell.
        for point in [txid(1), txid(3)] {
            assert_eq!(lock_of(Some(NET), &point, 0, &holder), Some(Lock::LegacySetUnavailable(300)));
            assert_eq!(spend_refused(Some(NET), 100, &point, 0, &holder), Some(Refusal::LegacySetUnavailable));
            assert_eq!(spend_refused(Some(NET), 300, &point, 0, &holder), None);
        }
        // A native output cannot be a legacy outpoint.
        assert_eq!(spend_refused(Some(NET), 100, &txid(3), 0, &native([0x11; 20])), None);
        // A listed script past the legacy cliff is reported as itself.
        assert_eq!(lock_of(Some(NET), &txid(3), 0, &carried(TEAM)), Some(Lock::Until(500)));
        // Below the gate nothing is refused, set or no set.
        assert_eq!(spend_refused(Some(NET), 99, &txid(1), 0, &holder), None);
    }

    #[test]
    fn install_accepts_exactly_the_pinned_set() {
        let points = vec![(txid(1), 0), (txid(2), 0), (txid(2), 1)];
        let _schedule = rehearsal::open(NET, Some((300, points.clone())), false, vec![]);
        assert!(!legacy_outpoints_ready(Some(NET)));
        // One outpoint short, one too many, one replaced, one repeated.
        assert!(matches!(
            install_legacy_outpoints(NET, points[..2].iter().copied()),
            Err(InstallError::Mismatch { expected_count: 3, found_count: 2, .. })
        ));
        let mut more = points.clone();
        more.push((txid(3), 0));
        assert!(matches!(install_legacy_outpoints(NET, more), Err(InstallError::Mismatch { found_count: 4, .. })));
        let mut other = points.clone();
        other[0] = (txid(9), 0);
        assert!(matches!(install_legacy_outpoints(NET, other), Err(InstallError::Mismatch { found_count: 3, .. })));
        let mut twice = points.clone();
        twice[1] = twice[0];
        assert_eq!(
            install_legacy_outpoints(NET, twice),
            Err(InstallError::DuplicateOutpoint { txid: txid(1), vout: 0 })
        );
        assert!(!legacy_outpoints_ready(Some(NET)));
        // The pinned set, in any order; a second call changes nothing.
        let mut shuffled = points.clone();
        shuffled.reverse();
        assert_eq!(install_legacy_outpoints(NET, shuffled), Ok(()));
        assert!(legacy_outpoints_ready(Some(NET)));
        assert_eq!(install_legacy_outpoints(NET, points), Ok(()));
        // A network without a legacy lockup has nothing to install.
        assert_eq!(install_legacy_outpoints(OTHER_NET, vec![(txid(1), 0)]), Err(InstallError::NoLegacyLockup));
        assert!(legacy_outpoints_ready(Some(OTHER_NET)));
        assert!(legacy_outpoints_ready(None));
    }

    #[test]
    fn mainnet_install_refuses_a_set_that_is_not_the_carryover() {
        // The real set is checked against the shipped file in the node
        // crate; here: anything else is refused and leaves nothing behind.
        let err = install_legacy_outpoints(MAINNET_NETWORK, vec![(txid(1), 0)]).unwrap_err();
        assert!(matches!(err, InstallError::Mismatch { expected_count: 452_726, found_count: 1, .. }));
        assert!(err.to_string().contains("452726"));
    }

    #[test]
    fn the_set_orders_by_txid_then_index_and_digests_its_keys() {
        let set = LegacyOutpoints::new(vec![(txid(2), 0), (txid(1), 256), (txid(1), 1)]).unwrap();
        assert_eq!(set.len(), 3);
        assert!(!set.is_empty());
        assert!(set.contains(&txid(1), 1) && set.contains(&txid(1), 256) && set.contains(&txid(2), 0));
        assert!(!set.contains(&txid(1), 0) && !set.contains(&txid(2), 1));
        let mut bytes = Vec::new();
        for (t, v) in [(txid(1), 1u32), (txid(1), 256), (txid(2), 0)] {
            bytes.extend_from_slice(&t);
            bytes.extend_from_slice(&v.to_be_bytes());
        }
        let expected: [u8; 32] = Sha3_256::digest(&bytes).into();
        assert_eq!(set.digest(), expected);
    }
}
