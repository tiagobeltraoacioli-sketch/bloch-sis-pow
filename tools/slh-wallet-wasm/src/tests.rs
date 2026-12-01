use super::*;

// Public BIP39 test mnemonic (all-zero entropy). Throwaway; never funded.
const M: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const ROOT: [u8; 32] = [0x5a; 32];

#[test]
fn derivation_is_the_node_keygen_on_the_cli_sub_seed() {
    let master = bip39::Mnemonic::parse(M).unwrap().to_seed("");
    let mut h = Sha3_256::new();
    h.update(b"bloch:hd:suite-0x0003:v1");
    h.update(master);
    h.update(0u32.to_le_bytes());
    let sub: [u8; 32] = h.finalize().into();
    let (pk, _sk) = slhdsa_suite::generate_keypair_from_seed(&sub).unwrap();
    let acc = account(M, 0, false).unwrap();
    assert_eq!(acc.public_key, pk);
    assert_eq!(&pk[..4], &[0xB1, 0x0C, 0x03, 0x00]);
    assert_eq!(pk.len(), 4 + 32 + 1793);
    assert!(crypto::is_slhdsa_hybrid_public_key(&pk));
    assert_eq!(acc.address, crypto::address_from_pubkey(&pk, false));
    assert!(acc.address.starts_with("bloch1q"));
    assert_eq!(acc.script_hash, <[u8; 32]>::from(Sha3_256::digest(&pk)));
    // The command-line wallet (`postern-wallet new --suite slh-dsa-falcon`)
    // derives with this function: a phrase written down there restores the
    // same address here, and the reverse.
    let phrase = bloch_crypto::wallet::SeedPhrase::parse(M).unwrap();
    let cli = slh_account::keypair_from_phrase(&phrase, 0, false).unwrap();
    assert_eq!(cli.public_key, pk);
    assert_eq!(cli.address, acc.address);
    assert_eq!(slh_account::keypair_from_phrase(&phrase, 7, false).unwrap().address, account(M, 7, false).unwrap().address);
    // Deterministic, index-separated, network-tagged.
    assert_eq!(account(M, 0, false).unwrap(), acc);
    assert_ne!(account(M, 1, false).unwrap().public_key, pk);
    assert_eq!(account(M, 0, true).unwrap().public_key, pk);
    assert_ne!(account(M, 0, true).unwrap().address, acc.address);
}

#[test]
fn vault_key_shares_nothing_with_the_default_suite_of_the_same_seed() {
    let master = bip39::Mnemonic::parse(M).unwrap().to_seed("");
    let (std_pk, _) = crypto::diversified_keypair(&master, 0).unwrap();
    let vault = account(M, 0, false).unwrap();
    assert_eq!(&std_pk[..4], &[0xB1, 0x0C, 0x01, 0x00]);
    assert_ne!(crypto::address_from_pubkey(&std_pk, false), vault.address);
    // Falcon halves differ (suite-domain-separated keygen).
    let std_falcon = &std_pk[std_pk.len() - 1793..];
    let vault_falcon = &vault.public_key[vault.public_key.len() - 1793..];
    assert_ne!(std_falcon, vault_falcon);
}

#[test]
fn signature_verifies_only_with_the_hf3_gate_open() {
    let acc = account(M, 0, false).unwrap();
    let sig = sign_spend_root(M, 0, &acc.public_key, &ROOT, slhdsa_suite::max_slhdsa_suite_signature_len()).unwrap();
    assert_eq!(&sig[..4], &[0xB1, 0x0C, 0x03, 0x00]);
    assert!(sig.len() <= slhdsa_suite::max_slhdsa_suite_signature_len());
    assert!(crypto::verify_spend(&acc.public_key, &ROOT, &sig, true));
    // Gate closed (mainnet today): refused, exactly like the context-free verifier.
    assert!(!crypto::verify_spend(&acc.public_key, &ROOT, &sig, false));
    assert!(!crypto::verify(&acc.public_key, &ROOT, &sig));
    let mut bad = sig.clone();
    bad[100] ^= 1;
    assert!(!crypto::verify_spend(&acc.public_key, &ROOT, &bad, true));
    assert!(!crypto::verify_spend(&acc.public_key, &[0u8; 32], &sig, true));
}

#[test]
fn signing_refuses_a_foreign_key_and_an_unreachable_bound() {
    let other = account(M, 1, false).unwrap();
    assert_eq!(sign_spend_root(M, 0, &other.public_key, &ROOT, 20_000), Err("mnemonic does not match the vault account"));
    let acc = account(M, 0, false).unwrap();
    // Below the fixed SLH half: no draw can ever fit.
    assert_eq!(sign_spend_root(M, 0, &acc.public_key, &ROOT, 7_000), Err("signature bound unreachable"));
}

#[test]
fn dispatcher_round_trip_and_input_validation() {
    let acc = dispatch(json!({"method":"account_from_mnemonic","args":{"mnemonic":M,"index":0}})).unwrap();
    let pk = acc["publicKeyHex"].as_str().unwrap().to_owned();
    let msg = hex::encode(ROOT);
    // The generic `sign` method of the first version is gone: the module
    // signs no caller-supplied bytes (stricter than the loader-side refusal
    // it replaces). `verify` is checked with a root signed natively.
    assert_eq!(
        dispatch(json!({"method":"sign","args":{"mnemonic":M,"publicKeyHex":pk,"messageHex":msg}})),
        Err("unknown method")
    );
    let signature = sign_spend_root(M, 0, &hex::decode(&pk).unwrap(), &ROOT, SIG_CEILING).unwrap();
    let v = dispatch(json!({"method":"verify","args":{"publicKeyHex":pk,"messageHex":msg,"signatureHex":hex::encode(signature)}})).unwrap();
    assert_eq!(v, json!({"validWhenActive": true, "validWhenInactive": false}));
    let fresh = dispatch(json!({"method":"new_mnemonic","args":{}})).unwrap();
    assert_eq!(fresh["mnemonic"].as_str().unwrap().split(' ').count(), 24);
    assert!(dispatch(json!({"method":"account_from_mnemonic","args":{"mnemonic":"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"}})).is_err());
    assert!(dispatch(json!({"method":"account_from_mnemonic","args":{"mnemonic":M,"index":2147483648u64}})).is_err());
    assert!(dispatch(json!({"method":"verify","args":{"publicKeyHex":"ZZ","messageHex":"","signatureHex":""}})).is_err());
    assert!(dispatch(json!({"method":"nope","args":{}})).is_err());
}

/// Cross-check of artifacts produced by the COMPILED wasm in a JS host
/// (postern-wallet tests/slh-core.test.mjs writes them). Skipped unless
/// `SLH_WASM_VECTORS` names the JSON file.
#[test]
fn wasm_generated_vectors_verify_under_the_node_crate() {
    let Ok(path) = std::env::var("SLH_WASM_VECTORS") else { return };
    let doc: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let rows = doc["vectors"].as_array().unwrap();
    assert!(!rows.is_empty());
    for row in rows {
        let pk = hex::decode(row["publicKeyHex"].as_str().unwrap()).unwrap();
        let msg = hex::decode(row["messageHex"].as_str().unwrap()).unwrap();
        let sig = hex::decode(row["signatureHex"].as_str().unwrap()).unwrap();
        let testnet = row["testnet"].as_bool().unwrap();
        assert_eq!(row["address"].as_str().unwrap(), crypto::address_from_pubkey(&pk, testnet));
        if let Some(m) = row["mnemonic"].as_str() {
            let idx = row["index"].as_u64().unwrap() as u32;
            assert_eq!(account(m, idx, testnet).unwrap().public_key, pk, "wasm keygen differs from node crate");
        }
        assert!(crypto::verify_spend(&pk, &msg, &sig, true), "wasm signature rejected by node verify_spend(.., true)");
        assert!(!crypto::verify_spend(&pk, &msg, &sig, false));
    }
    // Transfers built and signed by the COMPILED wasm: the node's decoder,
    // signing root, fee rule and spend verifier, as `judge` applies them.
    let transfers = doc["transfers"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    for row in transfers {
        let bytes = hex::decode(row["transactionHex"].as_str().unwrap()).unwrap();
        let epoch: u64 = row["epoch"].as_str().unwrap().parse().unwrap();
        let judged = judge(&bytes, epoch, row["baseFeeMillisatPerGas"].as_str().unwrap().parse().unwrap());
        assert_eq!(hex::encode(judged.txid), row["txid"].as_str().unwrap());
        assert_eq!(judged.fee.to_string(), row["feeSat"].as_str().unwrap());
        assert_eq!(hex::encode(&judged.public_key), row["publicKeyHex"].as_str().unwrap());
        assert_eq!(judged.created + judged.fee, row["spentSat"].as_str().unwrap().parse::<u128>().unwrap(),
            "wasm transfer does not conserve value at the node's own price");
    }
    eprintln!("cross-checked {} wasm transfers", transfers.len());
    eprintln!("cross-checked {} wasm vectors", rows.len());
}

/// The Standard (0x0001) account the PRODUCTION wallet core derives for the
/// same throwaway mnemonic (postern-wallet bloch_wallet_wasm.wasm, SHA-256
/// 2f6548cd…, `wallet_from_mnemonic`; recorded by tests/slh-core.test.mjs).
///
/// FINDING (2026-10-25): the production core derives under the pre-K-M3
/// `SeedVersion::V1LegacyPbkdf2Sha256`, not the current BIP39 default; the
/// node crate reproduces it byte-for-byte under that explicit version. The
/// Vault module is unrelated to either path (own phrase, BIP39 seed, P9c
/// sub-seed), and its address differs from both.
const PRODUCTION_CORE_STANDARD_ADDRESS: &str = "bloch1qd175656701479121291bdd9981ef75fb891e7e27728b819f";

#[test]
fn default_suite_derivation_is_unchanged_and_matches_the_production_core() {
    use bloch_crypto::address::Network;
    use bloch_crypto::wallet::{SeedPhrase, SeedVersion, Wallet};
    let sp = SeedPhrase::parse(M).unwrap();
    let w = Wallet::from_seed_versioned(&sp, "", SeedVersion::V1LegacyPbkdf2Sha256, Network::Mainnet).unwrap();
    let pk = w.public_key();
    assert_eq!(&pk[..4], &[0xB1, 0x0C, 0x01, 0x00]);
    assert_eq!(crypto::address_from_pubkey(pk, false), PRODUCTION_CORE_STANDARD_ADDRESS);
    let v2 = Wallet::from_seed(&sp, Network::Mainnet).unwrap();
    let vault = account(M, 0, false).unwrap().address;
    assert_ne!(vault, PRODUCTION_CORE_STANDARD_ADDRESS);
    assert_ne!(vault, crypto::address_from_pubkey(v2.public_key(), false));
}


// ── The transfer builder ────────────────────────────────────────────────────

use bloch_pos_committee::transition::PosTransaction as Tx;

const FLOOR: &str = "10"; // fee_market::MIN_BASE_FEE_MILLISAT_PER_GAS
const EPOCH: u64 = 9_888; // mainnet on 2026-12-01

fn vault() -> Account {
    account(M, 0, false).unwrap()
}
fn recipient() -> String {
    account(M, 1, false).unwrap().address
}
fn coin(n: u8, vout: u32, value: u64) -> Value {
    json!({ "txidHex": hex::encode([n; 32]), "vout": vout, "valueSat": value.to_string() })
}
fn review_args(amount: u64, coins: Vec<Value>) -> Value {
    json!({
        "publicKeyHex": hex::encode(vault().public_key),
        "toAddress": recipient(),
        "amountSat": amount.to_string(),
        "utxos": coins,
        "baseFeeMillisatPerGas": FLOOR,
        "tipMillisatPerGas": "0",
        "epoch": EPOCH,
    })
}
fn call(method: &str, args: &Value) -> Result<Value> {
    dispatch(json!({ "method": method, "args": args }))
}
fn sign_args(review_args: &Value, review: &Value) -> Value {
    let mut args = review_args.clone();
    args["reviewId"] = review["reviewId"].clone();
    args["mnemonic"] = json!(M);
    args
}
/// Review then sign, returning (review, signed).
fn review_and_sign(args: &Value) -> (Value, Value) {
    let review = call("transfer_review", args).unwrap();
    let signed = call("transfer_sign", &sign_args(args, &review)).unwrap();
    (review, signed)
}
fn num(v: &Value, key: &str) -> u128 {
    v[key].as_str().unwrap_or_else(|| panic!("{key} is not a string: {v}")).parse().unwrap()
}

/// What the node makes of transaction bytes at `epoch` and `base_fee`.
struct Judged {
    txid: [u8; 32],
    public_key: Vec<u8>,
    fee: u128,
    created: u128,
    outputs: Vec<(u64, [u8; 32])>,
    inputs: usize,
    declared: u64,
    encoded: u64,
}

/// Judge transaction bytes the way a node does, with the node's own code:
/// its decoder, the class its fee rule prices the witness with at `epoch`,
/// the signing root its transition and mempool door compute, and the spend
/// verifier with the gate as `epoch` puts it. Panics on anything a node
/// would refuse statelessly. (Ownership of the spent outputs and their values
/// are state; the local-network run covers them.)
fn judge(bytes: &[u8], epoch: u64, base_fee: u128) -> Judged {
    let tx = Tx::from_canonical_bytes(bytes).expect("the node's decoder accepts the bytes");
    assert_eq!(tx.canonical_bytes(), bytes, "canonical encoding");
    let Tx::TransferV2 { keys, inputs, outputs, tx_bytes, tip_millisat_per_gas } = &tx else {
        panic!("not a TransferV2")
    };
    assert_eq!(keys.len(), 1, "one witness key");
    assert!(inputs.iter().all(|i| i.key_index == 0));
    let key = &keys[0];
    assert!(crypto::is_spend_public_key_admissible(&key.pubkey, params::hf3_slh_suite_active(epoch)),
        "the mempool's suite policy admits the key at epoch {epoch}");
    let class = fee_market::eutxo_class_for_keys(epoch, [key.pubkey.as_slice()]);
    assert!(fee_market::intrinsic_gas(class, *tx_bytes) <= fee_market::MAX_TX_GAS);
    let charge = fee_market::charge(class, *tx_bytes, base_fee, *tip_millisat_per_gas);
    let encoded = bytes.len() as u64;
    assert!(*tx_bytes >= encoded, "UnderdeclaredSize");
    assert!(*tx_bytes - encoded <= fee_market::TX_BYTES_DECLARE_SLACK, "OverdeclaredSize");
    assert!(outputs.iter().all(|o| o.value >= params::MIN_TRANSFER_OUTPUT_SAT), "dust output");
    let domain: [u8; 32] = hex::decode(DOMAIN).unwrap().try_into().unwrap();
    let root = tx.checked_signing_root_for_network(epoch, Some(&domain)).expect("signing root");
    assert!(
        crypto::verify_spend(&key.pubkey, &root, &key.signature, params::hf3_slh_suite_active(epoch)),
        "the node's spend verifier accepts the witness at epoch {epoch}"
    );
    Judged {
        txid: tx.txid(),
        public_key: key.pubkey.clone(),
        fee: charge.base_fee_sat + charge.priority_fee_sat,
        created: outputs.iter().map(|o| u128::from(o.value)).sum(),
        outputs: outputs.iter().map(|o| (o.value, o.script_hash)).collect(),
        inputs: inputs.len(),
        declared: *tx_bytes,
        encoded,
    }
}

#[test]
fn the_pinned_domain_is_the_mainnet_manifest_digest() {
    let manifest = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../genesis/mainnet.manifest")).unwrap();
    assert_eq!(hex::encode(Sha3_256::digest(&manifest)), DOMAIN);
}

#[test]
fn display_numbers_and_the_fee_class_follow_the_consensus_rule() {
    // The numbers the wallets show their users are the rule's.
    assert_eq!(slh_account::VERIFY_GAS, fee_market::SLHDSA_FALCON_VERIFY_GAS);
    assert_eq!(slh_account::STANDARD_VERIFY_GAS, fee_market::HYBRID_VERIFY_GAS);
    assert_eq!(SIG_CEILING, slhdsa_suite::max_slhdsa_suite_signature_len());
    assert_eq!(SIG_CEILING, 9_322);
    // The reservation's undershoot (the Falcon half's variance) is inside the slack.
    assert!((1_462 - 42) as u64 <= fee_market::TX_BYTES_DECLARE_SLACK);
    // The class written out in the builder is the one the node prices this
    // witness with at every epoch at which the spend can be included.
    let key = vault().public_key;
    assert_eq!(params::HF3_SLH_SUITE_EPOCH, 7_360);
    for epoch in [7_360, 9_888, 10_399, 10_400, 10_401, 1_000_000, u64::MAX - 1] {
        assert_eq!(fee_market::eutxo_class_for_keys(epoch, [key.as_slice()]), TRANSFER_CLASS, "epoch {epoch}");
    }
    // Below the gate the node prices suite-blind, and refuses the key anyway.
    assert_ne!(fee_market::eutxo_class_for_keys(7_359, [key.as_slice()]), TRANSFER_CLASS);
    assert!(!crypto::is_spend_public_key_admissible(&key, params::hf3_slh_suite_active(7_359)));
}

#[test]
fn a_transfer_is_what_the_node_decodes_prices_and_verifies() {
    let args = review_args(250_000, vec![coin(1, 0, 1_000_000)]);
    let (review, signed) = review_and_sign(&args);
    let bytes = hex::decode(signed["transactionHex"].as_str().unwrap()).unwrap();
    let judged = judge(&bytes, EPOCH, 10);

    // One input, payment then change, both in the address form.
    let owner = vault();
    let paid_to = account(M, 1, false).unwrap();
    assert_eq!(judged.inputs, 1);
    assert_eq!(judged.public_key, owner.public_key);
    let fee = num(&review, "feeSat");
    assert_eq!(judged.fee, fee, "the review's fee is the node's charge");
    assert_eq!(fee, 12_537, "one-input fee at the floor price");
    assert_eq!(num(&review, "gas"), 1_253_666);
    assert_eq!(judged.declared, 11_316);
    let mut to_script = [0u8; 32];
    to_script[..20].copy_from_slice(&paid_to.script_hash[..20]);
    let mut change_script = [0u8; 32];
    change_script[..20].copy_from_slice(&owner.script_hash[..20]);
    assert_eq!(judged.outputs, vec![(250_000, to_script), (1_000_000 - 250_000 - 12_537, change_script)]);
    assert_eq!(review["toScriptHashHex"], hex::encode(to_script));
    assert_eq!(review["changeScriptHashHex"], hex::encode(change_script));
    assert_eq!(account_json(&owner)["addressScriptHashHex"], hex::encode(change_script));
    // Exact conservation at the node's price.
    assert_eq!(judged.created + judged.fee, 1_000_000);
    assert_eq!(num(&review, "spentSat"), 1_000_000);
    // The txid and the signing root were final at review time.
    assert_eq!(hex::encode(judged.txid), review["txid"].as_str().unwrap());
    assert_eq!(signed["txid"], review["txid"]);
    assert_eq!(signed["signingRootHex"], review["signingRootHex"]);
    assert_eq!(signed["feeSat"], review["feeSat"]);
    assert_eq!(signed["changeSat"], review["changeSat"]);
    assert_eq!(signed["sizeBytes"].as_u64().unwrap(), judged.encoded);
    let signature_len = signed["signatureLen"].as_u64().unwrap();
    assert!((4 + 7_856 + 42..=9_322).contains(&signature_len));
    assert_eq!(judged.encoded, 11_316 - (9_322 - signature_len));
    for (key, value) in [("suite", json!("0x0003")), ("format", json!("transfer-v2")), ("witnessKeyCount", json!(1)),
        ("inputCount", json!(1)), ("outputCount", json!(2)), ("toAddress", json!(recipient()))] {
        assert_eq!(review[key], value, "{key}");
    }
    assert_eq!(review["selectedUtxos"], json!([{ "txidHex": hex::encode([1u8; 32]), "vout": 0, "valueSat": "1000000" }]));
}

/// The 2026-12-07 flag day. A spend built for a block before epoch 10400 and
/// one built for a block at or after it sign the same root, cost the same and
/// are the same bytes up to the randomised signature; each verifies under the
/// node's rules of its epoch. If this test fails, the spend signing root has
/// started to depend on the epoch and the wallet must be re-examined.
#[test]
fn the_flag_day_at_epoch_10400_changes_nothing_a_spend_signs() {
    assert_eq!(params::FLAG_DAY_E10400, 10_400);
    // The three gates of that day, none of which a transfer's root reads...
    assert_eq!(params::ANCESTRY_SEED_ACTIVATION_EPOCH, 10_400);
    assert_eq!(params::STAKING_TX_METERING_ACTIVATION_EPOCH, 10_400);
    assert_eq!(params::STATIC_KEY_NETWORK_BINDING_ACTIVATION_EPOCH, 10_400);
    // ...and the one gate that WOULD change it, which is not armed.
    assert_eq!(params::SIGHASH_NETWORK_BINDING_ACTIVATION_EPOCH, u64::MAX);

    let mut at: Vec<(u64, Value, Vec<u8>)> = Vec::new();
    for epoch in [7_360u64, 10_399, 10_400, 10_401] {
        let mut args = review_args(250_000, vec![coin(1, 0, 1_000_000), coin(2, 3, 5_000)]);
        args["epoch"] = json!(epoch);
        let (review, signed) = review_and_sign(&args);
        let bytes = hex::decode(signed["transactionHex"].as_str().unwrap()).unwrap();
        // Valid under the rules of its own epoch, and of the other side.
        judge(&bytes, epoch, 10);
        judge(&bytes, 10_399, 10);
        judge(&bytes, 10_400, 10);
        at.push((epoch, review, bytes));
    }
    let (_, first_review, first_bytes) = &at[0];
    let unsigned = |bytes: &[u8]| {
        let Tx::TransferV2 { keys, inputs, outputs, tx_bytes, tip_millisat_per_gas } = Tx::from_canonical_bytes(bytes).unwrap() else {
            unreachable!()
        };
        (keys[0].pubkey.clone(), inputs, outputs, tx_bytes, tip_millisat_per_gas)
    };
    for (epoch, review, bytes) in &at[1..] {
        for field in ["signingRootHex", "txid", "feeSat", "changeSat", "declaredTxBytes", "gas"] {
            assert_eq!(review[field], first_review[field], "{field} at epoch {epoch}");
        }
        assert!(unsigned(bytes) == unsigned(first_bytes), "the transfer differs at epoch {epoch}");
        // The epoch is still part of what was reviewed.
        assert_ne!(review["reviewId"], first_review["reviewId"]);
    }
    // The root is the plain spend root on both sides of the flag day.
    let tx = Tx::from_canonical_bytes(first_bytes).unwrap();
    assert_eq!(first_review["signingRootHex"], hex::encode(tx.spend_signing_root()));
    assert_eq!(tx.checked_signing_root(10_399), tx.checked_signing_root(10_400));
}

#[test]
fn coins_are_taken_largest_first_and_only_as_many_as_needed() {
    // Listed smallest first and shuffled: selection does not follow the list.
    let coins = vec![coin(3, 0, 40_000), coin(9, 1, 900_000), coin(1, 0, 300_000), coin(5, 2, 600_000)];
    let review = call("transfer_review", &review_args(100_000, coins.clone())).unwrap();
    assert_eq!(review["inputCount"], 1);
    assert_eq!(review["selectedUtxos"][0]["valueSat"], "900000");
    // More than the largest: the two largest, listed in outpoint order.
    let review = call("transfer_review", &review_args(1_000_000, coins.clone())).unwrap();
    assert_eq!(review["inputCount"], 2);
    assert_eq!(review["selectedUtxos"][0]["txidHex"], hex::encode([5u8; 32]));
    assert_eq!(review["selectedUtxos"][1]["txidHex"], hex::encode([9u8; 32]));
    // Each extra input costs its 40 bytes: 640 gas, 6.4 sat at the floor.
    assert_eq!(num(&review, "declaredTxBytes"), 11_316 + 40);
    assert_eq!(num(&review, "feeSat"), 12_544);
    // The same coins in another order give the same transfer.
    let mut reversed = coins.clone();
    reversed.reverse();
    let again = call("transfer_review", &review_args(1_000_000, reversed)).unwrap();
    assert_eq!(again["txid"], review["txid"]);
    assert_eq!(again["reviewId"], review["reviewId"]);
    // Equal values: the lower outpoint first, whatever the listing order.
    let twins = |a: u8, b: u8| vec![coin(a, 0, 500_000), coin(b, 0, 500_000)];
    let one = call("transfer_review", &review_args(100_000, twins(7, 2))).unwrap();
    let other = call("transfer_review", &review_args(100_000, twins(2, 7))).unwrap();
    assert_eq!(one["selectedUtxos"], other["selectedUtxos"]);
    assert_eq!(one["selectedUtxos"][0]["txidHex"], hex::encode([2u8; 32]));
    // Everything: all four.
    let all = call("transfer_review", &review_args(1_800_000, coins)).unwrap();
    assert_eq!(all["inputCount"], 4);
    let (_, signed) = review_and_sign(&review_args(1_800_000, vec![coin(3, 0, 40_000), coin(9, 1, 900_000), coin(1, 0, 300_000), coin(5, 2, 600_000)]));
    assert_eq!(judge(&hex::decode(signed["transactionHex"].as_str().unwrap()).unwrap(), EPOCH, 10).inputs, 4);
}

#[test]
fn change_is_never_dust_and_an_exact_spend_has_no_change_output() {
    let fee_one = 12_537u64;
    // Exact: amount + fee == coin. One output; the declared size is still the
    // two-output trial (the production core's rule), 40 bytes over.
    let (review, signed) = review_and_sign(&review_args(500_000 - fee_one, vec![coin(1, 0, 500_000)]));
    assert_eq!(review["changeSat"], "0");
    assert_eq!(review["outputCount"], 1);
    let judged = judge(&hex::decode(signed["transactionHex"].as_str().unwrap()).unwrap(), EPOCH, 10);
    assert_eq!(judged.outputs.len(), 1);
    assert_eq!(judged.created + judged.fee, 500_000);
    // Change of 1..999 sat would be refused by every mempool and cannot be
    // left to the fee (conservation is exact). With a second coin the builder
    // takes it; with none it refuses and builds nothing.
    for dust in [1u64, 500, 999] {
        let amount = 500_000 - fee_one - dust;
        assert_eq!(
            call("transfer_review", &review_args(amount, vec![coin(1, 0, 500_000)])),
            Err("change would be below the minimum output"),
            "dust {dust}"
        );
        let review = call("transfer_review", &review_args(amount, vec![coin(1, 0, 500_000), coin(2, 0, 50_000)])).unwrap();
        assert_eq!(review["inputCount"], 2, "dust {dust}");
        assert!(num(&review, "changeSat") >= 1_000);
    }
    // Exactly the floor is not dust.
    let review = call("transfer_review", &review_args(500_000 - fee_one - 1_000, vec![coin(1, 0, 500_000)])).unwrap();
    assert_eq!(review["changeSat"], "1000");
    // Not enough, with and without the fee.
    assert_eq!(call("transfer_review", &review_args(500_000, vec![coin(1, 0, 500_000)])), Err("balance too low"));
    assert_eq!(call("transfer_review", &review_args(900_000, vec![coin(1, 0, 500_000), coin(2, 0, 300_000)])), Err("balance too low"));
}

#[test]
fn one_review_authorises_one_signature_of_exactly_that_transfer() {
    let args = review_args(250_000, vec![coin(1, 0, 1_000_000)]);
    // No review, no signature.
    let _ = call("transfer_cancel", &json!({}));
    let mut unreviewed = args.clone();
    unreviewed["reviewId"] = json!(hex::encode([0u8; 32]));
    unreviewed["mnemonic"] = json!(M);
    assert_eq!(call("transfer_sign", &unreviewed), Err("review required"));

    // Any change between review and sign is refused, and the refusal spends
    // the review: the next attempt needs a new one.
    for (field, value) in [
        ("amountSat", json!("250001")),
        ("toAddress", json!(vault().address)),
        ("baseFeeMillisatPerGas", json!("11")),
        ("tipMillisatPerGas", json!("1")),
        ("epoch", json!(EPOCH + 1)),
        ("utxos", json!([coin(1, 0, 1_000_001)])),
        ("utxos", json!([coin(1, 1, 1_000_000)])),
    ] {
        let review = call("transfer_review", &args).unwrap();
        let mut changed = sign_args(&args, &review);
        changed[field] = value;
        assert_eq!(call("transfer_sign", &changed), Err("review changed"), "{field}");
        assert_eq!(call("transfer_sign", &sign_args(&args, &review)), Err("review required"), "{field}: review was spent");
    }
    // A stated fee or change that differs from the reviewed one.
    for (field, value) in [("feeSat", "12538"), ("changeSat", "1")] {
        let review = call("transfer_review", &args).unwrap();
        let mut stated = sign_args(&args, &review);
        stated[field] = json!(value);
        assert_eq!(call("transfer_sign", &stated), Err("review changed"), "{field}");
    }
    // The reviewed values, stated, sign.
    let review = call("transfer_review", &args).unwrap();
    let mut stated = sign_args(&args, &review);
    stated["feeSat"] = review["feeSat"].clone();
    stated["changeSat"] = review["changeSat"].clone();
    let signed = call("transfer_sign", &stated).unwrap();
    // Single use.
    assert_eq!(call("transfer_sign", &stated), Err("review required"));
    // A second signature of the same review needs a second review, and it is
    // a different signature over the same transfer (fresh randomness).
    let review2 = call("transfer_review", &args).unwrap();
    assert_eq!(review2["reviewId"], review["reviewId"]);
    let signed2 = call("transfer_sign", &sign_args(&args, &review2)).unwrap();
    assert_eq!(signed2["txid"], signed["txid"]);
    assert_ne!(signed2["transactionHex"], signed["transactionHex"]);
    // Cancel, a newer review and any failed call withdraw a pending review.
    let review = call("transfer_review", &args).unwrap();
    assert_eq!(call("transfer_cancel", &json!({})).unwrap(), json!({ "cancelled": true }));
    assert_eq!(call("transfer_sign", &sign_args(&args, &review)), Err("review required"));
    let review = call("transfer_review", &args).unwrap();
    assert!(call("no_such_method", &json!({})).is_err());
    assert_eq!(call("transfer_sign", &sign_args(&args, &review)), Err("review required"));
    let older = call("transfer_review", &args).unwrap();
    let newer_args = review_args(260_000, vec![coin(1, 0, 1_000_000)]);
    let _newer = call("transfer_review", &newer_args).unwrap();
    assert_eq!(call("transfer_sign", &sign_args(&args, &older)), Err("review changed"));
}

#[test]
fn the_wrong_phrase_the_wrong_suite_and_bad_arguments_sign_nothing() {
    let args = review_args(250_000, vec![coin(1, 0, 1_000_000)]);
    // Another account of the same phrase, and another phrase altogether.
    let review = call("transfer_review", &args).unwrap();
    let mut other_index = sign_args(&args, &review);
    other_index["index"] = json!(1);
    assert_eq!(call("transfer_sign", &other_index), Err("mnemonic does not match the vault account"));
    let stranger = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title";
    let review = call("transfer_review", &args).unwrap();
    let mut other_phrase = sign_args(&args, &review);
    other_phrase["mnemonic"] = json!(stranger);
    assert_eq!(call("transfer_sign", &other_phrase), Err("mnemonic does not match the vault account"));
    let review = call("transfer_review", &args).unwrap();
    let mut no_phrase = sign_args(&args, &review);
    no_phrase.as_object_mut().unwrap().remove("mnemonic");
    assert_eq!(call("transfer_sign", &no_phrase), Err("missing string argument"));

    // A suite 0x0001 key is not this module's to spend from.
    let master = bip39::Mnemonic::parse(M).unwrap().to_seed("");
    let (standard_pk, _) = crypto::diversified_keypair(&master, 0).unwrap();
    let mut standard = args.clone();
    standard["publicKeyHex"] = json!(hex::encode(&standard_pk));
    assert_eq!(call("transfer_review", &standard), Err("not a suite 0x0003 public key"));

    let refused = |field: &str, value: Value| {
        let mut bad = args.clone();
        bad[field] = value;
        call("transfer_review", &bad).unwrap_err()
    };
    // Recipient: checksum, network, shape. The address is parsed HERE.
    let good = recipient();
    let mut typo = good.clone().into_bytes();
    let last = typo.len() - 1;
    typo[last] = if typo[last] == b'0' { b'1' } else { b'0' };
    assert_eq!(refused("toAddress", json!(String::from_utf8(typo).unwrap())), "invalid recipient address");
    assert_eq!(refused("toAddress", json!(account(M, 1, true).unwrap().address)), "recipient is not a mainnet address");
    assert_eq!(refused("toAddress", json!(hex::encode([7u8; 32]))), "invalid recipient address");
    assert_eq!(refused("toAddress", json!(hex::encode(&vault().public_key))), "invalid recipient address");
    // Amounts and prices: canonical decimal strings, in range.
    assert_eq!(refused("amountSat", json!(250_000)), "missing string argument");
    assert_eq!(refused("amountSat", json!("0250000")), "noncanonical integer");
    assert_eq!(refused("amountSat", json!("-1")), "noncanonical integer");
    assert_eq!(refused("amountSat", json!("2.5")), "noncanonical integer");
    assert_eq!(refused("amountSat", json!("999")), "amount below the minimum output");
    assert_eq!(refused("amountSat", json!("18446744073709551616")), "integer overflow");
    assert_eq!(refused("baseFeeMillisatPerGas", json!("9")), "invalid fee");
    assert_eq!(refused("epoch", json!(-1)), "noncanonical integer");
    // Coins.
    assert_eq!(refused("utxos", json!([])), "coin count out of range");
    assert_eq!(refused("utxos", json!([coin(1, 0, 0)])), "empty coin");
    assert_eq!(refused("utxos", json!([coin(1, 0, 600_000), coin(1, 0, 600_000)])), "duplicate coin");
    assert_eq!(refused("utxos", json!([coin(1, 0, 600_000), coin(1, 0, 700_000)])), "duplicate coin");
    assert_eq!(refused("utxos", json!([{ "txidHex": "ab", "vout": 0, "valueSat": "5" }])), "invalid hash");
    let mut foreign = coin(1, 0, 1_000_000);
    foreign["scriptHashHex"] = json!(hex::encode(account(M, 1, false).unwrap().script_hash));
    assert_eq!(refused("utxos", json!([foreign])), "coin owner mismatch");
    // Both forms of the owner's own script hash are accepted.
    for form in [hex::encode(vault().script_hash), account_json(&vault())["addressScriptHashHex"].as_str().unwrap().to_owned()] {
        let mut own = coin(1, 0, 1_000_000);
        own["scriptHashHex"] = json!(form);
        assert!(call("transfer_review", &review_args(250_000, vec![own])).is_ok());
    }
    let too_many: Vec<Value> = (0..=MAX_CANDIDATES as u32).map(|i| coin(1, i, 2_000)).collect();
    assert_eq!(refused("utxos", json!(too_many)), "coin count out of range");
    // Fields this module does not know are refused, not ignored.
    let mut extra = args.clone();
    extra["changeAddress"] = json!(recipient());
    assert_eq!(call("transfer_review", &extra), Err("unsupported field"));
    let mut extra_coin = coin(1, 0, 1_000_000);
    extra_coin["owner"] = json!("someone");
    assert_eq!(refused("utxos", json!([extra_coin])), "unsupported field");
    // `mnemonic` is not a review argument: reviewing never sees the phrase.
    let mut early = args.clone();
    early["mnemonic"] = json!(M);
    assert_eq!(call("transfer_review", &early), Err("unsupported field"));
}

#[test]
fn the_fee_ceilings_bound_what_a_page_can_make_the_owner_pay() {
    let with = |base: &str, tip: &str| {
        let mut args = review_args(250_000, vec![coin(1, 0, 2_000_000_000)]);
        args["baseFeeMillisatPerGas"] = json!(base);
        args["tipMillisatPerGas"] = json!(tip);
        call("transfer_review", &args)
    };
    // The tip may equal the base fee, not exceed it.
    // Base and priority fee are each rounded up to a whole satoshi.
    assert_eq!(num(&with("10", "10").unwrap(), "feeSat"), 2 * 12_537);
    assert_eq!(with("10", "11"), Err("tip above base fee"));
    // The whole fee stays under 0.1 BLCH whatever prices are reported.
    assert_eq!(MAX_FEE_SAT, 10_000_000);
    let highest = 7_976u128; // 1,253,666 gas: the last price under the ceiling
    assert!(num(&with(&highest.to_string(), "0").unwrap(), "feeSat") <= MAX_FEE_SAT);
    assert_eq!(with(&(highest + 1).to_string(), "0"), Err("fee above signer ceiling"));
    assert_eq!(with("4000", "4000"), Err("fee above signer ceiling"));
    assert!(with("3988", "3988").is_ok());
    assert_eq!(highest / 10, 797, "the ceiling leaves about 797 times the floor price");
}

#[test]
fn a_signed_transfer_is_bound_to_its_key_its_suite_and_its_bytes() {
    let args = review_args(250_000, vec![coin(1, 0, 1_000_000)]);
    let (review, signed) = review_and_sign(&args);
    let bytes = hex::decode(signed["transactionHex"].as_str().unwrap()).unwrap();
    let Tx::TransferV2 { keys, inputs, outputs, tx_bytes, tip_millisat_per_gas } = Tx::from_canonical_bytes(&bytes).unwrap() else {
        unreachable!()
    };
    let root: [u8; 32] = hex::decode(review["signingRootHex"].as_str().unwrap()).unwrap().try_into().unwrap();
    let (pk, sig) = (&keys[0].pubkey, &keys[0].signature);
    assert!(crypto::verify_spend(pk, &root, sig, true));
    // Gate closed, and every suite-blind verifier: refused.
    assert!(!crypto::verify_spend(pk, &root, sig, false));
    assert!(!crypto::verify(pk, &root, sig));
    assert!(!crypto::verify_enveloped_canonical(pk, &root, sig));
    // Another 0x0003 key, and a 0x0001 key.
    assert!(!crypto::verify_spend(&account(M, 1, false).unwrap().public_key, &root, sig, true));
    let master = bip39::Mnemonic::parse(M).unwrap().to_seed("");
    let (standard_pk, standard_sk) = crypto::diversified_keypair(&master, 0).unwrap();
    assert!(!crypto::verify_spend(&standard_pk, &root, sig, true));
    // A 0x0001 signature over the same root does not authorise this transfer.
    let standard_sig = crypto::sign(&standard_sk, &root).unwrap();
    assert!(!crypto::verify_spend(pk, &root, &standard_sig, true));
    // One flipped byte anywhere in the signature, in either half.
    for at in [4usize, 4_000, 7_859, 7_900, sig.len() - 1] {
        let mut damaged = sig.clone();
        damaged[at] ^= 1;
        assert!(!crypto::verify_spend(pk, &root, &damaged, true), "byte {at}");
    }
    // Any change to what was signed moves the root away from the signature.
    let mutate = |f: &dyn Fn(&mut Vec<TransferInputV2>, &mut Vec<TransferOutput>, &mut u64, &mut u128)| {
        let (mut i, mut o, mut b, mut t) = (inputs.clone(), outputs.clone(), tx_bytes, tip_millisat_per_gas);
        f(&mut i, &mut o, &mut b, &mut t);
        let tx = Tx::TransferV2 { keys: keys.clone(), inputs: i, outputs: o, tx_bytes: b, tip_millisat_per_gas: t };
        let domain: [u8; 32] = hex::decode(DOMAIN).unwrap().try_into().unwrap();
        let moved = tx.checked_signing_root_for_network(EPOCH, Some(&domain)).unwrap();
        assert_ne!(moved, root);
        assert!(!crypto::verify_spend(pk, &moved, sig, true));
    };
    mutate(&|_, o, _, _| o[0].value += 1);
    mutate(&|_, o, _, _| o[0].script_hash[0] ^= 1);
    mutate(&|_, o, _, _| o[1].script_hash[19] ^= 1);
    mutate(&|i, _, _, _| i[0].vout += 1);
    mutate(&|_, _, b, _| *b += 1);
    mutate(&|_, _, _, t| *t += 1);
}

#[test]
fn suite_info_reports_the_limits_and_the_signing_platform() {
    let info = call("suite_info", &json!({})).unwrap();
    assert_eq!(info["transferFormat"], "transfer-v2");
    assert_eq!(info["maxSignatureLen"], 9_322);
    assert_eq!(info["verifyGas"], 1_067_610);
    assert_eq!(info["standardVerifyGas"], 72_748);
    assert_eq!(info["networkDomainHex"], DOMAIN);
    assert_eq!(info["minOutputSat"], "1000");
    assert_eq!(info["maxFeeSat"], "10000000");
    let platform = &info["signingPlatform"];
    assert_eq!(platform["arch"], std::env::consts::ARCH);
    // Natively (these tests) the build has NOT opted in: signing is permitted
    // exactly where the signer was reviewed. The wasm artifact reports
    // arch wasm32, reviewed false, signingPermitted true (its manifest's
    // recorded opt-in); postern-wallet tests/slh-core.test.mjs pins that.
    let reviewed = matches!(std::env::consts::ARCH, "x86_64" | "aarch64");
    assert_eq!(platform["reviewed"], reviewed);
    assert_eq!(platform["signingPermitted"], reviewed);
    assert!(call("core_version", &json!({})).unwrap().as_str().unwrap().contains("0.2.0"));
}

/// The largest transfer: 128 inputs through one witness (the README's table).
#[test]
fn the_largest_transfer_spends_128_coins_through_one_witness() {
    let coins = |n: u32, value: u64| -> Vec<Value> { (0..n).map(|i| coin(4, i, value)).collect() };
    let args = review_args(250_000, coins(128, 2_066));
    let (review, signed) = review_and_sign(&args);
    assert_eq!(review["inputCount"], 128);
    assert_eq!(num(&review, "declaredTxBytes"), 16_396);
    assert_eq!(num(&review, "gas"), 1_334_946);
    assert_eq!(num(&review, "feeSat"), 13_350);
    assert_eq!(num(&review, "changeSat"), 128 * 2_066 - 250_000 - 13_350);
    let judged = judge(&hex::decode(signed["transactionHex"].as_str().unwrap()).unwrap(), EPOCH, 10);
    assert_eq!(judged.inputs, 128);
    assert_eq!(judged.created + judged.fee, 128 * 2_066);
    // A payment that would need a 129th coin is refused, not truncated.
    assert_eq!(call("transfer_review", &review_args(250_000, coins(200, 2_000))), Err("too many coins needed"));
}
