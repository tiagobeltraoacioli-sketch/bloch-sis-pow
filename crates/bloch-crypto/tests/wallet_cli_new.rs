// SPDX-License-Identifier: AGPL-3.0-or-later
//! The `postern-wallet new` command, run as the built binary.
//!
//! `new` prompts for a password on the terminal, so the unit tests in
//! `wallet/cli.rs` cover the write. What only the binary can show is the
//! ORDER: a refusal must come before any key is generated and before any
//! prompt, with the existing file untouched.
#![cfg(feature = "wallet-cli")]

use std::process::{Command, Stdio};

fn wallet() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_postern-wallet"));
    command.stdin(Stdio::null());
    command
}

#[test]
fn new_refuses_an_existing_keystore_before_generating_or_prompting() {
    let dir = tempfile::TempDir::new().unwrap();
    let output = dir.path().join("bloch-wallet.json");
    let first = b"{\"the\":\"only copy of the first key\"}";
    std::fs::write(&output, first).unwrap();

    let run = wallet().args(["new", "--output"]).arg(&output).output().unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert_eq!(run.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("already exists"), "{stdout}");
    assert!(stdout.contains("--overwrite-existing-keystore"), "{stdout}");
    assert!(!stdout.contains("Generating"), "no key may be generated before the refusal: {stdout}");
    assert!(!stdout.contains("password"), "no prompt may precede the refusal: {stdout}");
    assert_eq!(std::fs::read(&output).unwrap(), first, "the existing keystore must be untouched");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

/// The default destination is a fixed name in the working directory, which is
/// exactly how a second `new` used to destroy the first key.
#[test]
fn new_refuses_the_default_destination_when_it_exists() {
    let dir = tempfile::TempDir::new().unwrap();
    let default_output = dir.path().join("bloch-wallet.json");
    std::fs::write(&default_output, b"first").unwrap();
    let run = wallet().current_dir(dir.path()).arg("new").output().unwrap();
    assert_eq!(run.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&run.stdout).contains("already exists"));
    assert_eq!(std::fs::read(&default_output).unwrap(), b"first");
}

// ── `new --suite slh-dsa-falcon` ────────────────────────────────────────────

/// A loopback address nothing listens on (bound, then released).
fn closed_endpoint() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    format!("http://{}", listener.local_addr().unwrap())
}

/// A wallet that cannot confirm the suite on its network must not hand out a
/// suite 0x0003 address: offline is a refusal, said before anything is
/// generated, and it names the override.
#[test]
fn new_slh_refuses_when_the_suite_cannot_be_confirmed() {
    let dir = tempfile::TempDir::new().unwrap();
    let output = dir.path().join("vault.json");
    for spelling in ["slh-dsa-falcon", "vault", "0x0003"] {
        let run = wallet()
            .args(["--rpc", &closed_endpoint(), "new", "--suite", spelling, "--output"])
            .arg(&output)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&run.stdout);
        assert_eq!(run.status.code(), Some(1), "{stdout}");
        for needed in [
            "refusing to create a suite 0x0003 wallet",
            "did not answer",
            "CANNOT BE SPENT",
            "Nothing was generated",
            "--allow-unconfirmed-suite-activation",
        ] {
            assert!(stdout.contains(needed), "{needed}: {stdout}");
        }
        assert!(!stdout.contains("Generating"), "{stdout}");
        assert!(!stdout.contains("bloch1"), "no address may be shown: {stdout}");
        assert!(!output.exists());
    }
    // The default --rpc is the retired Genesis-3 port; a remote plain-HTTP
    // node is not asked without the transport flag. Both refuse the same way.
    let run = wallet()
        .args(["--rpc", "http://203.0.113.7:16310", "new", "--suite", "slh-dsa-falcon", "--output"])
        .arg(&output)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert_eq!(run.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("--allow-insecure-rpc") && stdout.contains("Nothing was generated"), "{stdout}");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

/// The override is honoured and says, in the output, what was not confirmed.
/// Without a terminal the phrase check then fails, and a failed phrase check
/// saves nothing.
#[test]
fn new_slh_with_the_override_proceeds_and_says_what_was_not_confirmed() {
    let dir = tempfile::TempDir::new().unwrap();
    let output = dir.path().join("vault.json");
    let run = wallet()
        .args(["--testnet", "--rpc", &closed_endpoint(), "new", "--suite", "slh-dsa-falcon"])
        .arg("--allow-unconfirmed-suite-activation")
        .arg("--output")
        .arg(&output)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    for needed in [
        "NOT CONFIRMED",
        "did not answer",
        "--allow-unconfirmed-suite-activation was given",
        "cannot be spent on a network where the suite is not active",
        "Generating SLH-DSA-SHAKE-128s + Falcon-1024 keypair (suite 0x0003)",
        "bloch1t",
        "do not match the recovery phrase",
        "Nothing was saved",
    ] {
        assert!(stdout.contains(needed), "{needed}: {stdout}");
    }
    assert_eq!(run.status.code(), Some(1), "{stdout}");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "a failed phrase check saves nothing");
}

/// The override names a suite 0x0003 risk; with the default suite it is a
/// mistake, not something to ignore silently.
#[test]
fn the_suite_override_is_refused_with_the_default_suite() {
    let dir = tempfile::TempDir::new().unwrap();
    let output = dir.path().join("wallet.json");
    let run = wallet()
        .args(["new", "--allow-unconfirmed-suite-activation", "--output"])
        .arg(&output)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert_eq!(run.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("only applies to --suite slh-dsa-falcon"), "{stdout}");
    assert!(!stdout.contains("Generating") && !output.exists(), "{stdout}");
}

/// The complete creation and the other commands on the keystore it writes,
/// through a real terminal (the command prompts for the phrase check and the
/// password): scripts/test-wallet-new-slh-tty.py.
#[cfg(unix)]
#[test]
fn new_slh_wallet_end_to_end_through_a_terminal() {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/test-wallet-new-slh-tty.py");
    let run = Command::new("python3")
        .arg(script)
        .arg(env!("CARGO_BIN_EXE_postern-wallet"))
        .output()
        .expect("run the Python PTY harness");
    assert!(
        run.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
