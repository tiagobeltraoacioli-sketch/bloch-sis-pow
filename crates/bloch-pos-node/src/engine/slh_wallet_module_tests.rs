// SPDX-License-Identifier: AGPL-3.0-or-later
//! The node's own mempool door judges what the browser wallet's
//! suite-0x0003 module builds (tools/slh-wallet-wasm, linked natively).
//!
//! The module's tests judge its transfers with the consensus crate's public
//! pieces (decoder, fee class, signing root, spend verifier). This is the
//! door itself, `engine::admissible`: the code every node runs on a
//! transaction arriving by RPC or gossip, with the real `HybridVerifier` and
//! the strict relay policy. It is stateless, so ownership and value of the
//! spent outputs are not judged here; a local network run is.
use super::admissible;
use bloch_pos_committee::{params, transition::PosTransaction};
use serde_json::{json, Value};

// Public BIP39 test mnemonic (all-zero entropy). Throwaway; never funded.
const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

fn module(method: &str, args: Value) -> Value {
    bloch_slh_wallet_wasm::dispatch(json!({ "method": method, "args": args }))
        .unwrap_or_else(|error| panic!("{method}: {error}"))
}

/// A transfer built and signed by the wallet module for a block of `epoch`.
fn wallet_transfer(epoch: u64, coins: Value) -> PosTransaction {
    let account = module("account_from_mnemonic", json!({ "mnemonic": PHRASE }));
    let recipient = module("account_from_mnemonic", json!({ "mnemonic": PHRASE, "index": 1 }));
    let mut args = json!({
        "publicKeyHex": account["publicKeyHex"],
        "toAddress": recipient["address"],
        "amountSat": "250000",
        "utxos": coins,
        "baseFeeMillisatPerGas": "10",
        "tipMillisatPerGas": "0",
        "epoch": epoch,
    });
    let review = module("transfer_review", args.clone());
    args["reviewId"] = review["reviewId"].clone();
    args["mnemonic"] = json!(PHRASE);
    let signed = module("transfer_sign", args);
    let bytes = super::super::codec::unhex(signed["transactionHex"].as_str().unwrap()).unwrap();
    PosTransaction::from_canonical_bytes(&bytes).expect("canonical Genesis-4 transaction")
}

fn one_coin() -> Value {
    json!([{ "txidHex": "11".repeat(32), "vout": 0, "valueSat": "1000000" }])
}

/// Admitted from the HF3 epoch on, on both sides of the 2026-12-07 flag day,
/// and refused the epoch before HF3 by the suite policy.
#[test]
fn the_wallet_modules_transfer_passes_the_mempool_door_from_hf3_across_the_flag_day() {
    assert_eq!(params::HF3_SLH_SUITE_EPOCH, 7_360);
    assert_eq!(params::FLAG_DAY_E10400, 10_400);
    for built_for in [7_360u64, 9_888, 10_399, 10_400, 10_401] {
        let tx = wallet_transfer(built_for, one_coin());
        // Judged at the epoch it was built for, and at every other epoch
        // from HF3 on: nothing the door reads changes at 10400.
        for wall_epoch in [7_360u64, 9_888, 10_399, 10_400, 10_401, 20_000] {
            admissible(&tx, wall_epoch)
                .unwrap_or_else(|why| panic!("built for {built_for}, judged at {wall_epoch}: {why}"));
        }
        let refusal = admissible(&tx, 7_359).expect_err("before HF3 the suite is not admitted");
        assert!(refusal.contains("non-hybrid public-key suite"), "{refusal}");
    }
}

#[test]
fn a_many_input_transfer_of_the_wallet_module_is_admitted() {
    let coins: Vec<Value> = (0..40u32)
        .map(|i| json!({ "txidHex": "22".repeat(32), "vout": i, "valueSat": "7000" }))
        .collect();
    let tx = wallet_transfer(10_400, Value::Array(coins));
    let PosTransaction::TransferV2 { keys, inputs, .. } = &tx else { panic!("not a TransferV2") };
    // One witness for every input: 250,000 + fee needs 38 of the 7,000-sat coins.
    assert_eq!(keys.len(), 1);
    assert!(inputs.len() > 30, "{}", inputs.len());
    admissible(&tx, 10_400).unwrap();
}

/// The door refuses what it should: a damaged witness, a witness moved onto
/// another transfer, and an over-declared size.
#[test]
fn a_damaged_or_transplanted_wallet_signature_is_refused_at_the_door() {
    let tx = wallet_transfer(9_888, one_coin());
    let PosTransaction::TransferV2 { keys, inputs, outputs, tx_bytes, tip_millisat_per_gas } = tx.clone() else {
        panic!("not a TransferV2")
    };
    admissible(&tx, 9_888).unwrap();
    let rebuilt = |keys: Vec<_>, outputs: Vec<_>, tx_bytes: u64| PosTransaction::TransferV2 {
        keys,
        inputs: inputs.clone(),
        outputs,
        tx_bytes,
        tip_millisat_per_gas,
    };
    // One bit of the SLH-DSA half, one bit of the Falcon half.
    for at in [100usize, keys[0].signature.len() - 10] {
        let mut damaged = keys.clone();
        damaged[0].signature[at] ^= 1;
        let refusal = admissible(&rebuilt(damaged, outputs.clone(), tx_bytes), 9_888).unwrap_err();
        assert!(refusal.contains("signature that does not verify"), "{refusal}");
    }
    // The same witness on a transfer that pays one satoshi more to the recipient.
    let mut redirected = outputs.clone();
    redirected[0].value += 1;
    redirected[1].value -= 1;
    let refusal = admissible(&rebuilt(keys.clone(), redirected, tx_bytes), 9_888).unwrap_err();
    assert!(refusal.contains("signature that does not verify"), "{refusal}");
    // A declared size the signature does not cover.
    let refusal = admissible(&rebuilt(keys.clone(), outputs.clone(), tx_bytes + 1), 9_888).unwrap_err();
    assert!(refusal.contains("signature that does not verify"), "{refusal}");
}
