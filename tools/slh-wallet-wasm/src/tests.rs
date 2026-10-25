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
    let sig = sign(M, 0, &acc.public_key, &ROOT, slhdsa_suite::max_slhdsa_suite_signature_len()).unwrap();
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
    assert_eq!(sign(M, 0, &other.public_key, &ROOT, 20_000), Err("mnemonic does not match the vault account"));
    let acc = account(M, 0, false).unwrap();
    // Below the fixed SLH half: no draw can ever fit.
    assert_eq!(sign(M, 0, &acc.public_key, &ROOT, 7_000), Err("signature bound unreachable"));
}

#[test]
fn dispatcher_round_trip_and_input_validation() {
    let acc = dispatch(json!({"method":"account_from_mnemonic","args":{"mnemonic":M,"index":0}})).unwrap();
    let pk = acc["publicKeyHex"].as_str().unwrap().to_owned();
    let msg = hex::encode(ROOT);
    let s = dispatch(json!({"method":"sign","args":{"mnemonic":M,"publicKeyHex":pk,"messageHex":msg}})).unwrap();
    let v = dispatch(json!({"method":"verify","args":{"publicKeyHex":pk,"messageHex":msg,"signatureHex":s["signatureHex"]}})).unwrap();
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
