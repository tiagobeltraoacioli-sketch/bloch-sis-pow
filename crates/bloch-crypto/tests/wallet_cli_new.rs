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
