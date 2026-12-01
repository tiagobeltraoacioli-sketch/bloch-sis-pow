// SPDX-License-Identifier: AGPL-3.0-or-later
//! Accounts of the optional signature suite `0x0003`
//! (SLH-DSA-SHAKE-128s ‖ Falcon-1024): the ONE derivation every wallet shares,
//! and the one reading of a node's answer that says whether such an account
//! can be spent from.
//!
//! ## Derivation
//!
//! A suite-0x0003 account (the "Vault" account type of the Postern wallet) has
//! its OWN 24-word BIP39 phrase, never the phrase of a suite-0x0001 account:
//!
//! ```text
//!   master  = BIP39 seed(phrase, passphrase = "")                    64 bytes
//!   sub     = SHA3-256("bloch:hd:suite-0x0003:v1" ‖ master ‖ index LE32)
//!   keypair = crypto::slhdsa_suite::generate_keypair_from_seed(sub)
//! ```
//!
//! This is the derivation of the browser module (`tools/slh-wallet-wasm`,
//! first written for the P9c command-line wallet). It lives here, once, so the
//! command-line wallet and the browser module call the same function: a
//! phrase written down from one restores the same address in the other. That
//! is not a convenience. The command-line wallet cannot build a transfer for
//! the live (Genesis-4) network, so for a key it creates the phrase IS the
//! spend path (restore it in a wallet that can).
//!
//! ## Admission
//!
//! This crate holds no activation constant (see `crypto::slhdsa_suite`). Coins
//! paid to a suite-0x0003 address on a network that does not accept the suite
//! cannot be spent, so before an address is handed out a wallet asks the
//! network. [`spend_admission`] is the reading of a Genesis-4 node's
//! `getchaininfo` answer; anything other than a clear yes is a no.

use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use super::{Keypair, SeedPhrase};
use crate::crypto::{self, slhdsa_suite};

/// Per-index sub-seed domain.
pub const HD_DOMAIN: &[u8] = b"bloch:hd:suite-0x0003:v1";
/// Highest accepted sub-index (exclusive).
pub const MAX_INDEX: u32 = 0x8000_0000;
/// A suite-0x0003 account phrase has exactly this many words (256 bits).
pub const PHRASE_WORDS: usize = 24;
/// The suite id as `getchaininfo.signature_suites` spells it.
pub const SUITE_ID_TEXT: &str = "0x0003";
/// The suite name as the node reports it.
pub const SUITE_NAME: &str = "SLH-DSA-SHAKE-128s+Falcon-1024";
/// Verification gas of one suite-0x0003 witness and of one suite-0x0001
/// witness. DISPLAY ONLY (what a wallet tells its user about fees): the rule
/// is `bloch_pos_committee::fee_market::{SLHDSA_FALCON_VERIFY_GAS,
/// HYBRID_VERIFY_GAS}`, which this crate cannot name. `tools/slh-wallet-wasm`
/// depends on both crates and pins these two numbers to the rule.
pub const VERIFY_GAS: u64 = 1_067_610;
pub const STANDARD_VERIFY_GAS: u64 = 72_748;

/// Per-index sub-seed of a 64-byte BIP39 master seed.
pub fn sub_seed(master: &[u8], index: u32) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    h.update(HD_DOMAIN);
    h.update(master);
    h.update(index.to_le_bytes());
    Zeroizing::new(h.finalize().into())
}

/// `(enveloped public key, enveloped secret key)` of account `index` under a
/// 64-byte BIP39 master seed.
pub fn keys_from_master_seed(master: &[u8], index: u32) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), &'static str> {
    if master.len() != 64 {
        return Err("master seed must be the 64-byte BIP39 seed");
    }
    if index >= MAX_INDEX {
        return Err("index out of range");
    }
    let sub = sub_seed(master, index);
    let (public, secret) = slhdsa_suite::generate_keypair_from_seed(&sub[..]).map_err(|_| "keygen failed")?;
    Ok((public, Zeroizing::new(secret)))
}

/// `(enveloped public key, enveloped secret key)` of account `index` of a
/// 24-word phrase. A shorter phrase is refused: this account type is created
/// with 256 bits and a 12-word phrase offered here is some other wallet's.
pub fn keys_from_phrase(phrase: &SeedPhrase, index: u32) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), &'static str> {
    if phrase.word_count() != PHRASE_WORDS {
        return Err("vault mnemonic must have 24 words");
    }
    let master = Zeroizing::new(phrase.to_seed_bytes());
    keys_from_master_seed(&master[..], index)
}

/// The wallet [`Keypair`] of account `index` of a 24-word phrase.
pub fn keypair_from_phrase(phrase: &SeedPhrase, index: u32, testnet: bool) -> Result<Keypair, &'static str> {
    let (public, mut secret) = keys_from_phrase(phrase, index)?;
    let address = crypto::address_from_pubkey(&public, testnet);
    Ok(Keypair::from_parts(std::mem::take(&mut *secret), public, address))
}

/// A new suite-0x0003 account: a fresh 24-word phrase and the keypair of its
/// account 0. The caller MUST show the phrase to the user and must not store
/// it unencrypted.
pub fn generate(testnet: bool) -> Result<(Keypair, SeedPhrase), String> {
    let phrase = SeedPhrase::generate().map_err(|e| e.to_string())?;
    let keypair = keypair_from_phrase(&phrase, 0, testnet)?;
    Ok((keypair, phrase))
}

/// Whether `public_key` is a well-formed suite-0x0003 key.
pub fn is_account_key(public_key: &[u8]) -> bool {
    crypto::is_slhdsa_hybrid_public_key(public_key)
}

/// What a node said about suite 0x0003 when the answer was a clear yes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpendAdmission {
    /// The epoch from which the node's rules accept the suite.
    pub activation_epoch: u64,
    /// The epoch of the node's head when it answered.
    pub epoch: u64,
}

/// Read a Genesis-4 node's `getchaininfo` result: is a suite-0x0003 spend
/// accepted on that network NOW?
///
/// `Ok` needs all of: a `signature_suites` list; exactly one row for
/// `"0x0003"`; `active == true` (the node's head epoch is past the gate) and
/// `spend_allowed == true` (so is its wall epoch, which mempool admission
/// reads); an integer `activation_epoch`; and an integer head `epoch` at or
/// past it. Everything else — the field missing (an older node, or not a
/// Genesis-4 node at all), the suite inactive, spends refused, a malformed,
/// duplicated or contradictory row — is `Err` with the reason. The rule is the
/// Postern wallet's (`browser/slh-suite.js`, `suiteVerdict`), on purpose.
pub fn spend_admission(chain_info: &serde_json::Value) -> Result<SpendAdmission, String> {
    let info = chain_info.as_object().ok_or("the node returned no chain information")?;
    let suites = match info.get("signature_suites") {
        None => {
            return Err("the node does not report signature_suites: it is older than the release that \
                        knows suite 0x0003, or it is not a Genesis-4 node"
                .into())
        }
        Some(value) => value.as_array().ok_or("the node's signature_suites is malformed")?,
    };
    let rows: Vec<&serde_json::Value> = suites
        .iter()
        .filter(|row| row.get("suite").and_then(serde_json::Value::as_str) == Some(SUITE_ID_TEXT))
        .collect();
    let row = match rows.as_slice() {
        [row] => *row,
        [] => return Err("the node does not list suite 0x0003".into()),
        _ => return Err("the node lists suite 0x0003 more than once".into()),
    };
    if row.get("active") != Some(&serde_json::Value::Bool(true)) {
        return Err("suite 0x0003 is not active on the node's chain".into());
    }
    if row.get("spend_allowed") != Some(&serde_json::Value::Bool(true)) {
        return Err("the node does not admit suite 0x0003 spends".into());
    }
    let activation_epoch = row
        .get("activation_epoch")
        .and_then(serde_json::Value::as_u64)
        .ok_or("the node names no activation epoch for suite 0x0003")?;
    let epoch = info
        .get("epoch")
        .and_then(serde_json::Value::as_u64)
        .ok_or("the node reports no epoch")?;
    if epoch < activation_epoch {
        return Err(format!(
            "the node's epoch {epoch} is before the activation epoch {activation_epoch} it reports"
        ));
    }
    Ok(SpendAdmission { activation_epoch, epoch })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Public BIP39 test mnemonic (all-zero entropy). Throwaway; never funded.
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

    #[test]
    fn derivation_is_bip39_then_the_domain_separated_sub_seed_then_the_suite_keygen() {
        let phrase = SeedPhrase::parse(PHRASE).unwrap();
        // The master seed is the BIP39 seed every other BIP39 tool computes.
        let master = bip39::Mnemonic::parse_normalized(PHRASE).unwrap().to_seed("");
        assert_eq!(phrase.to_seed_bytes(), master);
        let mut h = Sha3_256::new();
        h.update(b"bloch:hd:suite-0x0003:v1");
        h.update(master);
        h.update(0u32.to_le_bytes());
        let sub: [u8; 32] = h.finalize().into();
        assert_eq!(*sub_seed(&master, 0), sub);
        let (expected_public, expected_secret) = slhdsa_suite::generate_keypair_from_seed(&sub).unwrap();

        let (public, secret) = keys_from_phrase(&phrase, 0).unwrap();
        assert_eq!(public, expected_public);
        assert_eq!(secret.as_slice(), expected_secret.as_slice());
        assert_eq!(&public[..4], &[0xB1, 0x0C, 0x03, 0x00]);
        assert!(is_account_key(&public));

        let keypair = keypair_from_phrase(&phrase, 0, false).unwrap();
        assert_eq!(keypair.public_key, public);
        assert_eq!(keypair.address, crypto::address_from_pubkey(&public, false));
        assert!(keypair.address.starts_with("bloch1q"));
        // Index- and network-separated; the key itself is network-neutral.
        assert_ne!(keys_from_phrase(&phrase, 1).unwrap().0, public);
        let testnet = keypair_from_phrase(&phrase, 0, true).unwrap();
        assert_eq!(testnet.public_key, public);
        assert_ne!(testnet.address, keypair.address);
    }

    #[test]
    fn a_short_phrase_a_wrong_seed_length_and_a_high_index_are_refused() {
        let twelve = SeedPhrase::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        assert_eq!(keys_from_phrase(&twelve, 0).unwrap_err(), "vault mnemonic must have 24 words");
        assert!(keys_from_master_seed(&[7u8; 32], 0).is_err());
        assert!(keys_from_master_seed(&[7u8; 64], MAX_INDEX).is_err());
        assert!(keys_from_master_seed(&[7u8; 64], MAX_INDEX - 1).is_ok());
    }

    /// The account shares no key material with the suite-0x0001 wallets of
    /// the same phrase, under either seed version.
    #[test]
    fn the_account_is_disjoint_from_the_default_suite_wallets_of_the_same_phrase() {
        use crate::address::Network;
        use crate::wallet::{SeedVersion, Wallet};
        let phrase = SeedPhrase::parse(PHRASE).unwrap();
        let vault = keypair_from_phrase(&phrase, 0, false).unwrap();
        for version in [SeedVersion::V2Bip39Sha512, SeedVersion::V1LegacyPbkdf2Sha256] {
            let standard = Wallet::from_seed_versioned(&phrase, "", version, Network::Mainnet).unwrap();
            assert_ne!(standard.address().to_string(), vault.address);
            let standard_falcon = &standard.public_key()[standard.public_key().len() - 1793..];
            let vault_falcon = &vault.public_key[vault.public_key.len() - 1793..];
            assert_ne!(standard_falcon, vault_falcon);
        }
    }

    #[test]
    fn a_generated_account_is_recovered_by_its_phrase_and_signs() {
        let (keypair, phrase) = generate(true).unwrap();
        assert_eq!(phrase.word_count(), PHRASE_WORDS);
        assert!(is_account_key(&keypair.public_key));
        assert!(keypair.address.starts_with("bloch1t"));
        let again = keypair_from_phrase(&SeedPhrase::parse(&phrase.words().join(" ")).unwrap(), 0, true).unwrap();
        assert_eq!(again.address, keypair.address);
        assert_eq!(again.public_key, keypair.public_key);
        // The wallet signing entry point releases a suite-0x0003 signature
        // (verify-before-release knows the suite) and it verifies as a spend
        // only with the suite enabled.
        let root = [0x5A; 32];
        let signature = keypair.sign(&root).unwrap();
        assert!(crypto::verify_spend(&keypair.public_key, &root, &signature, true));
        assert!(!crypto::verify_spend(&keypair.public_key, &root, &signature, false));
        let (other, _) = generate(true).unwrap();
        assert!(!crypto::verify_spend(&other.public_key, &root, &signature, true), "wrong key");
    }

    fn info(suites: serde_json::Value, epoch: u64) -> serde_json::Value {
        json!({ "epoch": epoch, "height": 1, "signature_suites": suites })
    }
    fn row(active: bool, spend: bool, activation: serde_json::Value) -> serde_json::Value {
        json!({ "suite": "0x0003", "name": SUITE_NAME, "activation_epoch": activation, "active": active, "spend_allowed": spend })
    }

    /// The answer mainnet gave on 2026-12-01 (epoch 9888), abridged.
    #[test]
    fn the_mainnet_answer_is_a_yes() {
        let mainnet = json!({
            "epoch": 9888,
            "signature_suites": [
                { "suite": "0x0001", "name": "ML-DSA-65+Falcon-1024", "activation_epoch": 0, "active": true, "spend_allowed": true },
                { "suite": "0x0002", "name": "ML-DSA-65", "activation_epoch": 0, "active": true, "spend_allowed": false },
                { "suite": "0x0003", "name": "SLH-DSA-SHAKE-128s+Falcon-1024", "activation_epoch": 7360, "active": true, "spend_allowed": true },
            ],
        });
        assert_eq!(spend_admission(&mainnet), Ok(SpendAdmission { activation_epoch: 7360, epoch: 9888 }));
    }

    #[test]
    fn anything_short_of_a_clear_yes_is_a_no_with_its_reason() {
        let no = |value: serde_json::Value| spend_admission(&value).unwrap_err();
        // An older node, or a Genesis-3 node: no signature_suites at all.
        assert!(no(json!({ "epoch": 9888, "height": 5 })).contains("does not report signature_suites"));
        assert!(no(json!(null)).contains("no chain information"));
        assert!(no(json!([1, 2])).contains("no chain information"));
        assert!(no(json!({ "epoch": 9888, "signature_suites": "yes" })).contains("malformed"));
        assert!(no(info(json!([]), 9888)).contains("does not list"));
        assert!(no(info(json!([{ "suite": "0x0001", "active": true, "spend_allowed": true, "activation_epoch": 0 }]), 9888))
            .contains("does not list"));
        assert!(no(info(json!([row(true, true, json!(7360)), row(true, true, json!(7360))]), 9888)).contains("more than once"));
        // Inert gate (activation null), or armed but not reached.
        assert!(no(info(json!([row(false, false, json!(null))]), 9888)).contains("not active"));
        assert!(no(info(json!([row(false, false, json!(20000))]), 9888)).contains("not active"));
        // The head is past the gate but the wall clock is not, or the reverse.
        assert!(no(info(json!([row(true, false, json!(7360))]), 9888)).contains("does not admit"));
        assert!(no(info(json!([row(false, true, json!(7360))]), 9888)).contains("not active"));
        // Truthy is not true.
        assert!(no(info(json!([{ "suite": "0x0003", "active": "true", "spend_allowed": true, "activation_epoch": 7360 }]), 9888))
            .contains("not active"));
        assert!(no(info(json!([{ "suite": "0x0003", "active": true, "spend_allowed": 1, "activation_epoch": 7360 }]), 9888))
            .contains("does not admit"));
        // A yes that contradicts itself.
        assert!(no(info(json!([row(true, true, json!(null))]), 9888)).contains("no activation epoch"));
        assert!(no(info(json!([row(true, true, json!("7360"))]), 9888)).contains("no activation epoch"));
        assert!(no(info(json!([row(true, true, json!(-1))]), 9888)).contains("no activation epoch"));
        assert!(no(info(json!([row(true, true, json!(9889))]), 9888)).contains("before the activation epoch"));
        assert!(no(json!({ "signature_suites": [row(true, true, json!(7360))] })).contains("no epoch"));
        // The boundary itself is a yes.
        assert_eq!(
            spend_admission(&info(json!([row(true, true, json!(7360))]), 7360)),
            Ok(SpendAdmission { activation_epoch: 7360, epoch: 7360 })
        );
    }
}
