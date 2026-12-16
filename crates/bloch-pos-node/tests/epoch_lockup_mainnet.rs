//! Epoch lockup on the Genesis-4 mainnet: the constants in
//! `bloch_pos_committee::lockup` must describe the files this repository
//! ships.
//!
//! The legacy class of the lockup is defined by a set of 452,726 outpoints
//! that the consensus crate pins by size and digest and the node installs at
//! boot from the carryover snapshot. A pinned digest is a fact about a file;
//! by the rule of `published_checksums.rs` it is checked here, against
//! `carryover.tsv.gz` and `genesis/mainnet.manifest`, through the same path
//! the node takes at boot.
//!
//! One test function on purpose: the installed set lives for the life of the
//! process, so the order of the steps is part of what is checked.

use std::process::Command;

use bloch_pos_committee::lockup::{self, InstallError, Lock, MAINNET, MAINNET_NETWORK};
use bloch_pos_node::genesis::{epoch_lockup_boot_check, Manifest};

fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().expect("repository root")
}

fn carried(key_hash20: [u8; 20]) -> [u8; 32] {
    let mut script = [0u8; 32];
    script[..20].copy_from_slice(&key_hash20);
    script
}

#[test]
fn the_mainnet_lockup_schedule_describes_the_shipped_genesis() {
    let root = repo_root();

    // The manifest: its digest is the network the schedule is keyed by.
    let (mut manifest, digest) = Manifest::load(&root.join("genesis/mainnet.manifest")).expect("the mainnet manifest ships");
    assert_eq!(digest, MAINNET_NETWORK, "lockup::MAINNET_NETWORK is not the digest of genesis/mainnet.manifest");
    assert_eq!(manifest.network_domain(), MAINNET_NETWORK, "the manifest does not re-encode to the bytes it was read from");
    assert_eq!(manifest.genesis_time_ms, 1_786_656_679_962, "the cliffs in lockup.rs are derived from this instant");
    assert_eq!(manifest.slot_ms, 30_000);

    // Before the snapshot is ingested there is nothing to hand over: the
    // install fails, and what that means depends on the gate.
    let legacy = MAINNET.legacy.expect("mainnet locks the legacy outpoints");
    let early = manifest.install_epoch_lockup();
    assert!(matches!(early, Err(InstallError::Mismatch { expected_count: 452_726, found_count: 0, .. })), "{early:?}");
    assert!(!lockup::legacy_outpoints_ready(Some(MAINNET_NETWORK)));
    let inert = epoch_lockup_boot_check(early, u64::MAX).expect("an inert gate never stops the boot");
    assert!(inert.expect("reported").starts_with("WARNING"));
    let armed = epoch_lockup_boot_check(early, 12_000).expect_err("an armed gate without the set stops the boot");
    assert!(armed.contains("epoch 12000"), "{armed}");

    // Fail closed while the set is missing: any carried-form output reads
    // as possibly legacy, a native one does not.
    let stranger = carried([0x5C; 20]);
    assert_eq!(lockup::lock_of(Some(MAINNET_NETWORK), &[1; 32], 0, &stranger), Some(Lock::LegacySetUnavailable(32_850)));
    assert_eq!(lockup::lock_of(Some(MAINNET_NETWORK), &[1; 32], 0, &[0x5C; 32]), None);

    // The snapshot, through the node's own checked ingestion.
    let gz = root.join("carryover.tsv.gz");
    let tsv = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("epoch-lockup-carryover.tsv");
    let out = std::fs::File::create(&tsv).expect("temporary snapshot file");
    let status = Command::new("gzip").arg("-dc").arg(&gz).stdout(out).status().expect("gzip runs");
    assert!(status.success(), "gzip failed on {}", gz.display());
    let snapshot = manifest.ingest_carryover(&tsv).expect("the shipped snapshot is the committed one");
    std::fs::remove_file(&tsv).ok();
    assert_eq!(snapshot.entries.len() as u64, legacy.outpoint_count);

    // The install: exactly the pinned set, and idempotent.
    let installed = manifest.install_epoch_lockup();
    assert_eq!(installed, Ok(Some(452_726)), "the pinned count or digest in lockup::MAINNET is not that of carryover.tsv.gz");
    assert!(lockup::legacy_outpoints_ready(Some(MAINNET_NETWORK)));
    assert_eq!(manifest.install_epoch_lockup(), Ok(Some(452_726)));
    let line = epoch_lockup_boot_check(installed, u64::MAX).unwrap().unwrap();
    assert_eq!(line, "epoch lockup: 452726 legacy outpoints in place; the gate is inert");
    let line = epoch_lockup_boot_check(installed, 12_000).unwrap().unwrap();
    assert_eq!(line, "epoch lockup: 452726 legacy outpoints in place; the gate binds at epoch 12000");

    // Every carried outpoint is named, with the legacy cliff; the 38 rows
    // recorded under index 16777216 included (CARRYOVER-SNAPSHOT.md).
    let mut odd_index = 0;
    for entry in &manifest.carryover_entries {
        assert_eq!(
            lockup::lock_of(Some(MAINNET_NETWORK), &entry.txid, entry.vout, &entry.script_hash),
            Some(Lock::Until(32_850)),
        );
        // Carried form, without exception: the fail-closed arm of the rule
        // (no set installed) covers exactly this form.
        assert_eq!(entry.script_hash[20..], [0u8; 12]);
        odd_index += u32::from(entry.vout == 16_777_216);
    }
    assert_eq!(odd_index, 38);

    // Membership is by outpoint. Another index of a carried transaction and
    // an unknown transaction are free, for the same holder, and the missing
    // set no longer makes a stranger's carried output read as locked.
    let first = &manifest.carryover_entries[0];
    assert_eq!(lockup::lock_of(Some(MAINNET_NETWORK), &first.txid, first.vout + 1, &first.script_hash), None);
    assert_eq!(lockup::lock_of(Some(MAINNET_NETWORK), &[1; 32], 0, &first.script_hash), None);
    assert_eq!(lockup::lock_of(Some(MAINNET_NETWORK), &[1; 32], 0, &stranger), None);

    // The genesis allocations are not legacy outpoints.
    for allocation in manifest.allocation_outputs() {
        assert_eq!(
            lockup::lock_of(Some(MAINNET_NETWORK), &allocation.txid, allocation.vout, &allocation.script_hash),
            None,
            "a genesis allocation must not be caught by the legacy class"
        );
    }

    // The listed key: any outpoint, both output forms, the later cliff.
    let team = MAINNET.scripts[0].key_hash20;
    assert_eq!(lockup::lock_of(Some(MAINNET_NETWORK), &[1; 32], 0, &carried(team)), Some(Lock::Until(65_790)));
    let mut native = [0xA5u8; 32];
    native[..20].copy_from_slice(&team);
    assert_eq!(lockup::lock_of(Some(MAINNET_NETWORK), &[1; 32], 7, &native), Some(Lock::Until(65_790)));
    // No carried outpoint belongs to the listed key (its outputs were
    // created on Genesis-4), so the two classes do not overlap today.
    assert!(manifest.carryover_entries.iter().all(|e| e.script_hash[..20] != team));

    // The second listed key, a founder wallet under the twelve-month cliff:
    // any outpoint, both output forms. None of the carried outpoints is
    // its own, which is why it is listed by key.
    let founder = MAINNET.scripts[1].key_hash20;
    assert_eq!(MAINNET.scripts.len(), 2);
    assert_eq!(lockup::lock_of(Some(MAINNET_NETWORK), &[1; 32], 0, &carried(founder)), Some(Lock::Until(32_850)));
    let mut native = [0x5Au8; 32];
    native[..20].copy_from_slice(&founder);
    assert_eq!(lockup::lock_of(Some(MAINNET_NETWORK), &[1; 32], 7, &native), Some(Lock::Until(32_850)));
    assert!(manifest.carryover_entries.iter().all(|e| e.script_hash[..20] != founder));
    // Nor is either listed key a genesis allocation's owner.
    for allocation in manifest.allocation_outputs() {
        assert!(allocation.script_hash[..20] != team && allocation.script_hash[..20] != founder);
    }

    // As shipped: armed at epoch 10,440 (2026-12-07 21:31:19 UTC). Below it
    // nothing is refused; from it, each class until its own cliff. With the
    // real set installed, a carried outpoint and the two listed keys.
    assert_eq!(bloch_pos_committee::params::EPOCH_LOCKUP_ACTIVATION_EPOCH, 10_440);
    let until = |held: bool, unlock_epoch: u64| held.then_some(lockup::Refusal::Locked { unlock_epoch });
    for (epoch, twelve_months_held, team_held) in [
        (0, false, false),
        (10_400, false, false),
        (10_439, false, false),
        (10_440, true, true),
        (32_849, true, true),
        (32_850, false, true),
        (65_789, false, true),
        (65_790, false, false),
    ] {
        assert_eq!(
            lockup::spend_refused(Some(MAINNET_NETWORK), epoch, &first.txid, first.vout, &first.script_hash),
            until(twelve_months_held, 32_850),
            "carried outpoint at epoch {epoch}"
        );
        assert_eq!(
            lockup::spend_refused(Some(MAINNET_NETWORK), epoch, &[1; 32], 0, &carried(founder)),
            until(twelve_months_held, 32_850),
            "founder wallet at epoch {epoch}"
        );
        assert_eq!(
            lockup::spend_refused(Some(MAINNET_NETWORK), epoch, &[1; 32], 0, &carried(team)),
            until(team_held, 65_790),
            "team allocation at epoch {epoch}"
        );
    }
    // What a carried outpoint paid, and a stranger's output, are free.
    assert_eq!(lockup::spend_refused(Some(MAINNET_NETWORK), 10_440, &[1; 32], 0, &first.script_hash), None);
    assert_eq!(lockup::spend_refused(Some(MAINNET_NETWORK), 10_440, &[1; 32], 0, &stranger), None);
}
