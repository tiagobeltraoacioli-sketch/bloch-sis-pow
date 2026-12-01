// SPDX-License-Identifier: AGPL-3.0-or-later
//! Browser wallet module for the OPTIONAL HF3 suite 0x0003
//! (SLH-DSA-SHAKE-128s ‖ Falcon-1024).
//!
//! This is a thin JSON shim over the node's own crates; it contains no
//! cryptography and no transaction format of its own. Keys come from
//! `bloch_crypto::wallet::slh_account` (the derivation the command-line wallet
//! shares) and `crypto::slhdsa_suite::generate_keypair_from_seed`; a transfer
//! is the node's `PosTransaction::TransferV2`, priced by `fee_market::charge`,
//! signed over `checked_signing_root_for_network` and encoded by
//! `canonical_bytes`, so it is byte-compatible with the node release it is
//! built from by construction. It is a SEPARATE module from the production
//! wallet core (`bloch_wallet_wasm.wasm`, suite 0x0001), which it neither
//! replaces nor touches.
//!
//! ## What it signs, and what it does not
//!
//! The module signs exactly one thing: the spend signing root of a transfer
//! it built itself from typed arguments (`transfer_review`, then
//! `transfer_sign`). It has NO method that signs caller-supplied bytes. The
//! first version (8ff42304) had a generic `sign` over any message, which the
//! JavaScript loader refused to expose (wallet review WK-08: "that needs a
//! typed, domain-prefixed operation inside the WASM first"); this is that
//! operation, and the generic method is gone from the dispatcher. It never
//! exports a secret key and it has no networking.
//!
//! ## Consensus status
//!
//! Suite 0x0003 is accepted by consensus from
//! `bloch_pos_committee::params::HF3_SLH_SUITE_EPOCH` (armed: 7360). On a
//! network where that gate is not active, funds sent to a 0x0003 address are
//! UNSPENDABLE. This module does not know the chain it is asked about; the
//! host must obtain the gate from the chain and refuse to create or pay
//! 0x0003 addresses while it is closed.
//!
//! ## The epoch-10400 flag day (2026-12-07)
//!
//! Nothing a wallet spend signs changes at epoch 10400. The three gates armed
//! there (`ANCESTRY_SEED_ACTIVATION_EPOCH`, `STAKING_TX_METERING_ACTIVATION_EPOCH`,
//! `STATIC_KEY_NETWORK_BINDING_ACTIVATION_EPOCH`; docs/FLAG-DAY-E10400.md §2)
//! change the committee seed, add a transaction-count bound per block and
//! bind VALIDATOR static-key duty signatures to the network. The spend
//! signing root would change only when
//! `params::SIGHASH_NETWORK_BINDING_ACTIVATION_EPOCH` arms, and that gate is
//! `u64::MAX`. The module still takes the including block's epoch and signs
//! `checked_signing_root_for_network(epoch, mainnet domain)`, the function
//! the transition and the mempool door call, so a rebuild against a release
//! that arms that gate binds the network without a code change here. Tests
//! pin both facts (`the_flag_day_at_epoch_10400_changes_nothing_a_spend_signs`).
//!
//! ## Signing platform (review F2, bloch-crypto 0d092199)
//!
//! `bloch-crypto` refuses to sign on a target where the constant-time
//! argument of the integer-only Falcon signer has not been reviewed (it rests
//! on constant-time 32x32->64 multiplication; reviewed on x86_64 and aarch64),
//! unless the build opts in. wasm32 is such a target and this module is built
//! for it, so its manifest opts in (`allow-unvetted-signing-arch`, for the
//! wasm32 target only; see Cargo.toml for the reasons). Signing goes through
//! the wallet's own entry point (`wallet::Keypair::sign_fitting`), so the
//! platform rule, the refusal to sign under a seeded RNG scope and
//! verify-before-release all apply here exactly as in the command-line
//! wallet. `suite_info` reports the platform so a host can tell its user.
//!
//! ## Derivation (independent seed)
//!
//! A vault account has its OWN 24-word BIP39 mnemonic, never the standard
//! account's. `master = BIP39 seed(mnemonic, passphrase = "")` (64 bytes),
//! then the per-index sub-seed
//! `SHA3-256("bloch:hd:suite-0x0003:v1" ‖ master ‖ index LE32)`, then
//! the suite keygen `slhdsa_suite::generate_keypair_from_seed`
//! (`bloch_crypto::wallet::slh_account::keys_from_master_seed`).
//!
//! ## ABI
//!
//! `sw_alloc(len) -> ptr`, `sw_free(ptr, len)`, `sw_call(ptr, len) -> u64`
//! (`ptr << 32 | len` of a response buffer the host must `sw_free`). Request
//! `{"method": "...", "args": {...}}`; response `{"ok": true, "result": ...}`
//! or `{"ok": false, "error": "..."}`. WASI `random_get` must be a CSPRNG.
//!
//! | Method | Arguments | Reply |
//! |---|---|---|
//! | `core_version` | none | string |
//! | `suite_info` | none | sizes, limits, `signingPlatform` |
//! | `new_mnemonic` | none | `mnemonic` |
//! | `account_from_mnemonic` | `mnemonic`, `index`?, `testnet`? | `address`, `publicKeyHex`, `scriptHashHex`, `addressScriptHashHex` |
//! | `verify` | `publicKeyHex`, `messageHex`, `signatureHex` | `validWhenActive`, `validWhenInactive` |
//! | `transfer_review` | `publicKeyHex`, `toAddress`, `amountSat`, `utxos`, `baseFeeMillisatPerGas`, `tipMillisatPerGas`, `epoch` | the priced transfer and `reviewId` |
//! | `transfer_sign` | the review arguments, `reviewId`, `mnemonic`, `index`?, `feeSat`?, `changeSat`? | `transactionHex`, `txid`, ... |
//! | `transfer_cancel` | none | `cancelled` |

use bloch_crypto::crypto::{self, slhdsa_suite};
use bloch_crypto::wallet::slh_account;
use bloch_pos_committee::{
    fee_market, params,
    transition::{canonicalize_witness_table, PosTransaction, TransferInputV2, TransferOutput, WitnessKey},
};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use std::{cell::Cell, cell::RefCell, collections::BTreeMap};
use zeroize::{Zeroize, Zeroizing};

/// Suite handled by this module.
pub const SUITE: u16 = crypto::SUITE_SLHDSA128S_FALCON1024;
/// Per-index HD sub-seed domain; identical to the CLI wallet.
pub const SLH_HD_DOMAIN: &[u8] = slh_account::HD_DOMAIN;
/// Highest accepted sub-index (exclusive), matching the CLI namespace.
pub const MAX_INDEX: u32 = slh_account::MAX_INDEX;
/// UX hint only (measured 2026-10-19: 2.5 s median on an idle Xeon).
pub const SIGN_SECONDS_HINT: u32 = 3;
/// Shortest canonical compact Falcon-1024 signature (wire rule 42..=1462).
const MIN_FALCON_SIG_LEN: usize = 42;
const MAX_REQUEST: usize = 1024 * 1024;
const VERSION: &str = "bloch-slh-wallet-wasm 0.2.0 · SLH-DSA-SHAKE-128s‖Falcon-1024 (suite 0x0003)";

/// The Genesis-4 mainnet network domain: SHA3-256 of `genesis/mainnet.manifest`
/// (what `getl2settlement.network` reports and the state commits). It is what
/// the spend signing root binds once `SIGHASH_NETWORK_BINDING_ACTIVATION_EPOCH`
/// arms; below that gate (`u64::MAX` in this release) it plays no part. A
/// test recomputes it from the manifest in this repository.
pub const DOMAIN: &str = "f47d3e498ff978e34471dafff5f94fe139fc3ff489b1a00f469c030258311966";

/// The signature length a transfer reserves before it is signed: the largest
/// enveloped suite-0x0003 signature. `tx_bytes` sits inside the signing root,
/// so the declaration is fixed first and the real signature, never longer, is
/// dropped in afterwards (`devnet_tools::build_transfer_v2`). The SLH-DSA half
/// is fixed-length, so the real encoding undershoots by at most the Falcon
/// half's variance (1,420 bytes), inside `fee_market::TX_BYTES_DECLARE_SLACK`.
pub const SIG_CEILING: usize = params::SLHDSA_FALCON_MAX_ENVELOPED_SIG_LEN;
/// Most coins a caller may offer for selection.
pub const MAX_CANDIDATES: usize = 1024;
/// Most coins one transfer spends.
pub const MAX_INPUTS: usize = 128;

/// Signer-side fee ceilings, the L2 deposit signer's (review R503-1). The fee
/// is the one value of a transfer that goes to neither the owner nor the
/// recipient, and the tip is the one price the page alone decides.
///
/// 1. The tip may not exceed the base fee. The base fee the page reports is
///    checked by the network (consensus requires exact conservation at the
///    including block's base fee); the tip is not.
pub const MAX_TIP_PER_BASE_FEE: u128 = 1;
/// 2. The whole fee (base + priority, at the declared size) may not exceed
///    0.1 BLCH, whatever prices the page reports. At the floor price a
///    one-input transfer of this suite pays 12,537 sat; the ceiling is first
///    reached above about 797 times the floor price
///    (`the_fee_ceilings_bound_what_a_page_can_make_the_owner_pay`).
pub const MAX_FEE_SAT: u128 = 10_000_000;

const REVIEW_FINGERPRINT: &[u8] = b"BLOCH:WALLET:SLH-TRANSFER:REVIEW:V1";
const REVIEW_KEYS: &[&str] = &[
    "publicKeyHex", "toAddress", "amountSat", "utxos", "baseFeeMillisatPerGas", "tipMillisatPerGas", "epoch",
];
/// `transfer_sign` takes the review fields, the fingerprint, the account
/// phrase, and optionally the reviewed fee and change, which must then equal
/// the rebuilt ones.
const SIGN_ONLY_KEYS: &[&str] = &["reviewId", "mnemonic", "index", "feeSat", "changeSat"];
const UTXO_KEYS: &[&str] = &["txidHex", "vout", "valueSat", "scriptHashHex"];

type Result<T> = std::result::Result<T, &'static str>;

/// Public account material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub public_key: Vec<u8>,
    pub address: String,
    pub script_hash: [u8; 32],
}

fn master_seed(mnemonic: &str) -> Result<Zeroizing<[u8; 64]>> {
    let m = bip39::Mnemonic::parse_normalized(mnemonic).map_err(|_| "invalid mnemonic")?;
    if m.word_count() != 24 {
        return Err("vault mnemonic must have 24 words");
    }
    Ok(Zeroizing::new(m.to_seed("")))
}

/// Per-index sub-seed (`slh_account::sub_seed`).
pub fn sub_seed(master: &[u8], index: u32) -> Zeroizing<[u8; 32]> {
    slh_account::sub_seed(master, index)
}

/// Deterministic keypair `(enveloped pk, enveloped sk)` for `index`.
pub fn keypair(mnemonic: &str, index: u32) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    if index >= MAX_INDEX {
        return Err("index out of range");
    }
    let master = master_seed(mnemonic)?;
    // The one derivation the command-line wallet shares.
    slh_account::keys_from_master_seed(&master[..], index)
}

/// Address and script hash of an enveloped public key, exactly as the node.
pub fn account_of(public_key: &[u8], testnet: bool) -> Account {
    Account {
        public_key: public_key.to_vec(),
        address: crypto::address_from_pubkey(public_key, testnet),
        script_hash: Sha3_256::digest(public_key).into(),
    }
}

pub fn account(mnemonic: &str, index: u32, testnet: bool) -> Result<Account> {
    let (pk, _sk) = keypair(mnemonic, index)?;
    Ok(account_of(&pk, testnet))
}

/// The node's ownership rule (`transition::owns`): the full key hash, or the
/// carried form (its first 20 bytes followed by twelve zero bytes).
fn owns(key_hash: &[u8; 32], script_hash: &[u8; 32]) -> bool {
    key_hash == script_hash || script_hash[20..] == [0u8; 12] && key_hash[..20] == script_hash[..20]
}

/// The ADDRESS form of a script hash: the 20 bytes a `bloch1q...` address
/// encodes followed by twelve zero bytes. It is the carried arm of the node's
/// ownership rule and the form the web wallet's balance view and Send index
/// by, so it is the form both outputs of a transfer take here: the recipient's
/// (all an address can name) and the change (to stay visible in the wallet).
fn address_script(hash20: &[u8]) -> [u8; 32] {
    let mut script = [0u8; 32];
    script[..20].copy_from_slice(&hash20[..20]);
    script
}

/// Sign ONE 32-byte spend signing root with the account key, through the
/// wallet's signing entry point: refused on a platform the build does not
/// accept, refused under a seeded RNG scope, re-drawn with fresh randomness
/// until the enveloped signature is at most `max_len` bytes
/// (`crypto::sign_fitting`), and released only if it verifies under the
/// account's own public key. It is then verified once more here under
/// `verify_spend(.., true)`, the verifier consensus applies to this suite.
///
/// Not reachable from the WASM ABI except through `transfer_sign`, which
/// computes `root` itself from the transfer it built.
pub fn sign_spend_root(
    mnemonic: &str,
    index: u32,
    expected_public_key: &[u8],
    root: &[u8; 32],
    max_len: usize,
) -> Result<Vec<u8>> {
    // The SLH half is fixed-length; below it plus the shortest Falcon draw no
    // retry can ever fit, so refuse without spending 64 slow signatures.
    if max_len < crypto::SUITE_HEADER_LEN + slhdsa_suite::SLHDSA128S_SIG_LEN + MIN_FALCON_SIG_LEN {
        return Err("signature bound unreachable");
    }
    let (pk, mut sk) = keypair(mnemonic, index)?;
    if pk != expected_public_key {
        return Err("mnemonic does not match the vault account");
    }
    if bloch_crypto::wallet::signing_platform_status().is_err() {
        return Err("signing is refused on this platform by this build");
    }
    let address = crypto::address_from_pubkey(&pk, false);
    // `Keypair` wipes its secret on drop; the secret is moved in, not copied.
    let signer = bloch_crypto::wallet::Keypair::from_parts(std::mem::take(&mut *sk), pk.clone(), address);
    let sig = signer.sign_fitting(root, max_len).map_err(|_| "signing failed")?;
    drop(signer);
    if !crypto::verify_spend(&pk, root, &sig, true) {
        return Err("self-verification failed");
    }
    Ok(sig)
}

fn new_mnemonic() -> Result<Zeroizing<String>> {
    use rand::RngCore as _;
    let mut entropy = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(&mut entropy[..]);
    let m = bip39::Mnemonic::from_entropy(&entropy[..]).map_err(|_| "entropy rejected")?;
    Ok(Zeroizing::new(m.to_string()))
}

fn arg_str<'a>(a: &'a Value, k: &str) -> Result<&'a str> {
    a.get(k).and_then(Value::as_str).ok_or("missing string argument")
}
fn lower_hex(s: &str, max: usize) -> Result<Vec<u8>> {
    if s.len() > max * 2 || s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("invalid hex");
    }
    hex::decode(s).map_err(|_| "invalid hex")
}
fn arg_hex(a: &Value, k: &str, max: usize) -> Result<Vec<u8>> {
    lower_hex(arg_str(a, k)?, max)
}
fn arg_hash(a: &Value, k: &str) -> Result<[u8; 32]> {
    arg_hex(a, k, 32)?.try_into().map_err(|_| "invalid hash")
}
fn arg_index(a: &Value) -> Result<u32> {
    match a.get("index") {
        None => Ok(0),
        Some(v) => v.as_u64().and_then(|n| u32::try_from(n).ok()).filter(|n| *n < MAX_INDEX).ok_or("invalid index"),
    }
}
fn arg_testnet(a: &Value) -> Result<bool> {
    match a.get("testnet") {
        None => Ok(false),
        Some(v) => v.as_bool().ok_or("invalid testnet flag"),
    }
}
/// Canonical decimal string: digits only, no sign, no leading zero.
fn decimal<T: std::str::FromStr>(s: &str) -> Result<T> {
    if s.is_empty() || s.len() > 39 || s.len() > 1 && s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("noncanonical integer");
    }
    s.parse().map_err(|_| "integer overflow")
}
/// An amount or a price: a canonical decimal STRING only. A JSON number
/// cannot carry a satoshi amount exactly past 2^53.
fn arg_decimal<T: std::str::FromStr>(a: &Value, k: &str) -> Result<T> {
    decimal(arg_str(a, k)?)
}
/// A canonical decimal string or a JSON unsigned integer (coin rows, epoch).
fn arg_integer<T: std::str::FromStr + TryFrom<u64>>(a: &Value, k: &str) -> Result<T> {
    match a.get(k) {
        Some(Value::String(s)) => decimal(s),
        Some(Value::Number(n)) => T::try_from(n.as_u64().ok_or("noncanonical integer")?).map_err(|_| "integer overflow"),
        _ => Err("missing integer"),
    }
}
/// Refuse fields this module does not understand: a page must never believe
/// an argument (a change address, a different key) was honoured.
fn only_keys(v: &Value, allowed: &[&[&str]]) -> Result<()> {
    let map = v.as_object().ok_or("missing args")?;
    if map.keys().all(|k| allowed.iter().any(|set| set.contains(&k.as_str()))) {
        Ok(())
    } else {
        Err("unsupported field")
    }
}
fn account_json(acc: &Account) -> Value {
    json!({
        "suite": "0x0003",
        "suiteName": "SLH-DSA-SHAKE-128s+Falcon-1024",
        "address": acc.address,
        "publicKeyHex": hex::encode(&acc.public_key),
        "scriptHashHex": hex::encode(acc.script_hash),
        // The form coins paid to `address` are held under, and the form this
        // module's change takes (`getutxos` is asked by this value).
        "addressScriptHashHex": hex::encode(address_script(&acc.script_hash)),
    })
}

// ── Transfer builder ────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Coin {
    txid: [u8; 32],
    vout: u32,
    value: u64,
}

/// A priced transfer, unsigned (the witness slot is empty).
pub struct Built {
    pub tx: PosTransaction,
    pub review: Value,
    pub id: [u8; 32],
    pub fee: u128,
    pub change: u64,
    pub signing_root: [u8; 32],
    pub public_key: Vec<u8>,
}

/// The one-owner `TransferV2` of this module: `spent` through one witness key
/// (`key_index` 0) to `outputs`, with `signature` in the witness slot.
fn transfer_v2(
    public_key: &[u8],
    spent: &[Coin],
    outputs: Vec<TransferOutput>,
    tx_bytes: u64,
    tip: u128,
    signature: Vec<u8>,
) -> PosTransaction {
    let mut keys = vec![WitnessKey { pubkey: public_key.to_vec(), signature }];
    let mut inputs: Vec<TransferInputV2> =
        spent.iter().map(|c| TransferInputV2 { txid: c.txid, vout: c.vout, key_index: 0 }).collect();
    // One key: already the one order consensus accepts. Called so that this
    // stays true by the node's own function rather than by assumption.
    canonicalize_witness_table(&mut keys, &mut inputs);
    PosTransaction::TransferV2 { keys, inputs, outputs, tx_bytes, tip_millisat_per_gas: tip }
}

/// The fee class of a transfer whose one witness is a suite-0x0003 key.
///
/// Wherever such a witness is VALID it is priced per suite: the verifier and
/// the fee rule read the same gate (`params::HF3_SLH_SUITE_EPOCH`; "the
/// verifier and the fee rule cannot arm apart"), so this is
/// `fee_market::eutxo_class_for_keys(epoch, [key])` at every epoch at which
/// the spend can be included at all. It is written out instead of derived
/// from the epoch on purpose: below the gate the suite-blind class would
/// price a transfer no block can carry anyway, and a host-supplied epoch
/// must not be able to choose the price. A test pins the equality from the
/// activation epoch on, across the 10400 flag day.
pub const TRANSFER_CLASS: fee_market::TxClass = fee_market::TxClass::EutxoSuites { hybrid: 0, slh_falcon: 1 };

/// Select coins, price the transfer and build it unsigned, from typed
/// arguments. Modelled on the production core's Genesis-4 builder
/// (postern-wallet `tools/wasm-rebuild/core-crate/src/g4.rs`): coins largest
/// first until they cover the amount plus the fee of the transfer that spends
/// exactly those coins; the fee is priced on a trial transfer with BOTH
/// outputs and a ceiling-length signature, and that size is what the transfer
/// declares whether or not a change output survives. Differences, all
/// stricter: always the one-owner `TransferV2` (a V1 transfer would carry and
/// pay for one 9.3 KB witness per input); change below the relay dust floor
/// is never created (more coins are taken, or the transfer is refused);
/// ties between equal coins are broken by outpoint, so the selection does
/// not depend on the order the page lists them in; the signer's own fee
/// ceilings; and exact conservation is asserted before anything is returned.
pub fn build_transfer(args: &Value, signing: bool) -> Result<Built> {
    only_keys(args, if signing { &[REVIEW_KEYS, SIGN_ONLY_KEYS] } else { &[REVIEW_KEYS] })?;

    let public_key = arg_hex(args, "publicKeyHex", 4096)?;
    if !crypto::is_slhdsa_hybrid_public_key(&public_key) {
        return Err("not a suite 0x0003 public key");
    }
    let owner: [u8; 32] = Sha3_256::digest(&public_key).into();
    let change_script = address_script(&owner);

    // Recipient: a mainnet address, checksum verified here, not by the page.
    let to_text = arg_str(args, "toAddress")?;
    if to_text.len() > 128 {
        return Err("invalid recipient address");
    }
    let to = bloch_crypto::address::Address::parse(to_text).map_err(|_| "invalid recipient address")?;
    if to.network() != bloch_crypto::address::Network::Mainnet {
        return Err("recipient is not a mainnet address");
    }
    let to_script = address_script(to.hash());

    let amount: u64 = arg_decimal(args, "amountSat")?;
    if amount < params::MIN_TRANSFER_OUTPUT_SAT {
        return Err("amount below the minimum output");
    }

    let rows = args.get("utxos").and_then(Value::as_array).ok_or("missing coins")?;
    if rows.is_empty() || rows.len() > MAX_CANDIDATES {
        return Err("coin count out of range");
    }
    let mut coins = Vec::with_capacity(rows.len());
    for row in rows {
        only_keys(row, &[UTXO_KEYS])?;
        let value: u64 = arg_integer(row, "valueSat")?;
        if value == 0 {
            return Err("empty coin");
        }
        // Optional: when the page passes the output's script hash, it must be
        // one this key opens under the node's rule.
        if row.get("scriptHashHex").is_some() && !owns(&owner, &arg_hash(row, "scriptHashHex")?) {
            return Err("coin owner mismatch");
        }
        coins.push(Coin { txid: arg_hash(row, "txidHex")?, vout: arg_integer(row, "vout")?, value });
    }
    // No outpoint twice: consensus refuses a duplicate spend point.
    coins.sort();
    if !coins.windows(2).all(|w| (w[0].txid, w[0].vout) < (w[1].txid, w[1].vout)) {
        return Err("duplicate coin");
    }
    // Largest first; equal values in outpoint order (already sorted).
    coins.sort_by(|a, b| b.value.cmp(&a.value));

    let base_fee: u128 = arg_decimal(args, "baseFeeMillisatPerGas")?;
    if !(fee_market::MIN_BASE_FEE_MILLISAT_PER_GAS..=fee_market::MAX_BASE_FEE_MILLISAT_PER_GAS).contains(&base_fee) {
        return Err("invalid fee");
    }
    let tip: u128 = arg_decimal(args, "tipMillisatPerGas")?;
    if tip > fee_market::MAX_TIP_MILLISAT_PER_GAS {
        return Err("tip above ceiling");
    }
    if tip > base_fee.saturating_mul(MAX_TIP_PER_BASE_FEE) {
        return Err("tip above base fee");
    }
    let epoch: u64 = arg_integer(args, "epoch")?;
    let network_domain: [u8; 32] = hex::decode(DOMAIN).unwrap().try_into().unwrap();

    let mut total = 0u128;
    let mut dust_change = false;
    for count in 1..=coins.len().min(MAX_INPUTS) {
        total = total.checked_add(u128::from(coins[count - 1].value)).ok_or("coin sum overflow")?;
        let mut spent = coins[..count].to_vec();
        spent.sort(); // inputs in outpoint order, whatever the selection order
        let trial = transfer_v2(
            &public_key,
            &spent,
            vec![
                TransferOutput { value: amount, script_hash: to_script },
                TransferOutput { value: 0, script_hash: change_script },
            ],
            0,
            tip,
            vec![0u8; SIG_CEILING],
        );
        let tx_bytes = trial.canonical_bytes().len() as u64;
        if fee_market::intrinsic_gas(TRANSFER_CLASS, tx_bytes) > fee_market::MAX_TX_GAS {
            return Err("gas ceiling");
        }
        let charge = fee_market::charge(TRANSFER_CLASS, tx_bytes, base_fee, tip);
        let fee = charge.base_fee_sat.checked_add(charge.priority_fee_sat).ok_or("fee overflow")?;
        if fee > MAX_FEE_SAT {
            return Err("fee above signer ceiling");
        }
        let need = fee.checked_add(u128::from(amount)).ok_or("amount overflow")?;
        if total < need {
            continue;
        }
        let change = u64::try_from(total - need).map_err(|_| "change overflow")?;
        if change != 0 && change < params::MIN_TRANSFER_OUTPUT_SAT {
            // A change output below the dust floor is refused by every
            // mempool, and conservation is exact, so the remainder cannot be
            // left to the fee either. One more coin lifts it over the floor.
            dust_change = true;
            continue;
        }
        let mut outputs = vec![TransferOutput { value: amount, script_hash: to_script }];
        if change != 0 {
            outputs.push(TransferOutput { value: change, script_hash: change_script });
        }
        let output_count = outputs.len();
        let tx = transfer_v2(&public_key, &spent, outputs, tx_bytes, tip, Vec::new());
        // Exact conservation, as consensus checks it: spent == created + fee.
        if total != u128::from(amount) + u128::from(change) + fee {
            return Err("invalid transfer");
        }
        let signing_root = tx
            .checked_signing_root_for_network(epoch, Some(&network_domain))
            .ok_or("signing root unavailable")?;
        let unsigned_bytes = tx.canonical_bytes();
        // Fingerprint of the complete typed review: the whole witness-free
        // transaction (key, coins, outputs, size, tip), the root that will be
        // signed and the context it was priced with.
        let mut h = Sha3_256::new();
        h.update(REVIEW_FINGERPRINT);
        h.update((unsigned_bytes.len() as u64).to_le_bytes());
        h.update(&unsigned_bytes);
        h.update(signing_root);
        h.update(epoch.to_le_bytes());
        h.update(base_fee.to_le_bytes());
        h.update(fee.to_le_bytes());
        h.update(total.to_le_bytes());
        for coin in &spent {
            h.update(coin.value.to_le_bytes());
        }
        let id: [u8; 32] = h.finalize().into();
        let review = json!({
            "suite": "0x0003",
            "format": "transfer-v2",
            "toAddress": to.to_string(),
            "toScriptHashHex": hex::encode(to_script),
            "amountSat": amount.to_string(),
            "feeSat": fee.to_string(),
            "baseFeeSat": charge.base_fee_sat.to_string(),
            "priorityFeeSat": charge.priority_fee_sat.to_string(),
            "changeSat": change.to_string(),
            "spentSat": total.to_string(),
            "gas": charge.gas.to_string(),
            "declaredTxBytes": tx_bytes.to_string(),
            "inputCount": spent.len(),
            "outputCount": output_count,
            "witnessKeyCount": 1,
            "selectedUtxos": spent.iter().map(|c| json!({
                "txidHex": hex::encode(c.txid), "vout": c.vout, "valueSat": c.value.to_string(),
            })).collect::<Vec<_>>(),
            "baseFeeMillisatPerGas": base_fee.to_string(),
            "tipMillisatPerGas": tip.to_string(),
            "epoch": epoch.to_string(),
            "ownerHashHex": hex::encode(owner),
            "changeScriptHashHex": hex::encode(change_script),
            // Witness-free, so both are already final here.
            "signingRootHex": hex::encode(signing_root),
            "txid": hex::encode(tx.txid()),
            "reviewId": hex::encode(id),
        });
        return Ok(Built { tx, review, id, fee, change, signing_root, public_key });
    }
    if dust_change {
        return Err("change would be below the minimum output");
    }
    if coins.len() > MAX_INPUTS {
        return Err("too many coins needed");
    }
    Err("balance too low")
}

thread_local! {
    /// The fingerprint of the one reviewed transfer `transfer_sign` may sign.
    static PENDING: Cell<Option<[u8; 32]>> = const { Cell::new(None) };
    static BUFFERS: RefCell<BTreeMap<usize, Box<[u8]>>> = const { RefCell::new(BTreeMap::new()) };
}

fn transfer_review(args: &Value) -> Result<Value> {
    PENDING.with(|p| p.set(None));
    let built = build_transfer(args, false)?;
    PENDING.with(|p| p.set(Some(built.id)));
    Ok(built.review)
}

fn transfer_sign(args: &Value) -> Result<Value> {
    // Consumed before anything else: one review authorises one attempt.
    let expected = PENDING.with(|p| p.take()).ok_or("review required")?;
    let Built { tx, id, fee, change, signing_root, public_key, .. } = build_transfer(args, true)?;
    if arg_hash(args, "reviewId")? != expected || id != expected {
        return Err("review changed");
    }
    if args.get("feeSat").is_some() && arg_decimal::<u128>(args, "feeSat")? != fee
        || args.get("changeSat").is_some() && arg_decimal::<u64>(args, "changeSat")? != change
    {
        return Err("review changed");
    }
    let PosTransaction::TransferV2 { keys, inputs, outputs, tx_bytes, tip_millisat_per_gas } = tx else {
        return Err("invalid transfer");
    };
    // What is about to be signed pays its change, if any, to this key's
    // address form, which this key opens under the node's rule.
    let owner: [u8; 32] = Sha3_256::digest(&public_key).into();
    if outputs.len() > 2 || outputs.get(1).is_some_and(|c| c.script_hash != address_script(&owner) || !owns(&owner, &c.script_hash)) {
        return Err("invalid transfer");
    }
    let mnemonic = Zeroizing::new(arg_str(args, "mnemonic")?.to_owned());
    let signature = sign_spend_root(&mnemonic, arg_index(args)?, &public_key, &signing_root, SIG_CEILING)?;
    drop(mnemonic);
    let signature_len = signature.len();
    let signed = PosTransaction::TransferV2 {
        keys: vec![WitnessKey { pubkey: keys[0].pubkey.clone(), signature }],
        inputs,
        outputs,
        tx_bytes,
        tip_millisat_per_gas,
    };
    let encoded = signed.canonical_bytes();
    // The node's own decoder must return this very transaction; the declared
    // size must cover the signed encoding (consensus: UnderdeclaredSize) and
    // not exceed it past the slack (mempool policy; consensus once
    // TX_BYTES_BOUND arms); and signing must not have moved the root.
    if PosTransaction::from_canonical_bytes(&encoded).ok().as_ref() != Some(&signed)
        || tx_bytes < encoded.len() as u64
        || tx_bytes - encoded.len() as u64 > fee_market::TX_BYTES_DECLARE_SLACK
        || signed.checked_signing_root_for_network(arg_integer(args, "epoch")?, Some(&hex::decode(DOMAIN).unwrap().try_into().unwrap()))
            != Some(signing_root)
    {
        return Err("invalid transfer");
    }
    Ok(json!({
        "transactionHex": hex::encode(&encoded),
        "txid": hex::encode(signed.txid()),
        "signingRootHex": hex::encode(signing_root),
        "feeSat": fee.to_string(),
        "changeSat": change.to_string(),
        "sizeBytes": encoded.len(),
        "declaredTxBytes": tx_bytes.to_string(),
        "signatureLen": signature_len,
    }))
}

/// JSON dispatcher. Secret string arguments are wiped after every call, and
/// any failed call withdraws a pending review.
pub fn dispatch(mut request: Value) -> Result<Value> {
    let result = dispatch_inner(&request);
    if let Some(Value::String(s)) = request.get_mut("args").and_then(|a| a.get_mut("mnemonic")) {
        s.zeroize();
    }
    if result.is_err() {
        PENDING.with(|p| p.set(None));
    }
    result
}

fn dispatch_inner(request: &Value) -> Result<Value> {
    let method = request.get("method").and_then(Value::as_str).ok_or("missing method")?;
    let empty = json!({});
    let a = request.get("args").unwrap_or(&empty);
    match method {
        "core_version" => Ok(json!(VERSION)),
        "suite_info" => Ok(json!({
            "suite": "0x0003",
            "suiteName": "SLH-DSA-SHAKE-128s+Falcon-1024",
            "publicKeyLen": crypto::SUITE_HEADER_LEN + slhdsa_suite::slhdsa_suite_pubkey_body_len(),
            "maxSignatureLen": slhdsa_suite::max_slhdsa_suite_signature_len(),
            "signSecondsHint": SIGN_SECONDS_HINT,
            "hdDomain": "bloch:hd:suite-0x0003:v1",
            // The module cannot know the chain's HF3 gate; the host must ask the chain.
            "gate": "host-supplied",
            "transferFormat": "transfer-v2",
            "maxCandidateCoins": MAX_CANDIDATES,
            "maxInputs": MAX_INPUTS,
            "minOutputSat": params::MIN_TRANSFER_OUTPUT_SAT.to_string(),
            "maxFeeSat": MAX_FEE_SAT.to_string(),
            "verifyGas": fee_market::SLHDSA_FALCON_VERIFY_GAS,
            "standardVerifyGas": fee_market::HYBRID_VERIFY_GAS,
            "networkDomainHex": DOMAIN,
            // Review F2: where this build signs, whether the Falcon signer's
            // constant-time argument was reviewed there, and whether signing
            // is permitted (reviewed, or the build opted in).
            "signingPlatform": {
                "arch": crypto::hardening::target_arch(),
                "reviewed": crypto::hardening::signing_platform_check().is_ok(),
                "signingPermitted": bloch_crypto::wallet::signing_platform_status().is_ok(),
            },
        })),
        "new_mnemonic" => {
            let m = new_mnemonic()?;
            Ok(json!({ "mnemonic": m.as_str() }))
        }
        "account_from_mnemonic" => {
            let m = Zeroizing::new(arg_str(a, "mnemonic")?.to_owned());
            Ok(account_json(&account(&m, arg_index(a)?, arg_testnet(a)?)?))
        }
        "verify" => {
            let pk = arg_hex(a, "publicKeyHex", 4096)?;
            let msg = arg_hex(a, "messageHex", 64 * 1024)?;
            let sig = arg_hex(a, "signatureHex", 16 * 1024)?;
            Ok(json!({
                // Cryptographic validity with the HF3 gate open.
                "validWhenActive": crypto::verify_spend(&pk, &msg, &sig, true),
                // The context-free verdict (gate closed): false for 0x0003.
                "validWhenInactive": crypto::verify_spend(&pk, &msg, &sig, false),
            }))
        }
        "transfer_review" => transfer_review(a),
        "transfer_sign" => transfer_sign(a),
        "transfer_cancel" => {
            PENDING.with(|p| p.set(None));
            Ok(json!({ "cancelled": true }))
        }
        // There is no "sign": this module signs no caller-supplied bytes.
        _ => Err("unknown method"),
    }
}

// ── WASM ABI ────────────────────────────────────────────────────────────────
//
// The discipline of the L2 deposit signer (tools/l2-deposit-wallet-wasm,
// review R503-2), under this module's own export names.

/// Freed heap memory is wiped before it returns to the allocator: the shared
/// crypto crates free copies of key material (the seeded RNG state, temporary
/// key encodings) without clearing them. `realloc` is deliberately the
/// default (allocate, copy, free), so the old block of a grown buffer is
/// wiped too. WASM artifact only.
#[cfg(target_arch = "wasm32")]
mod wiping {
    use std::alloc::{GlobalAlloc, Layout, System};
    pub struct Wiping;
    // SAFETY: every call is forwarded to `System` with the caller's own
    // layout; `dealloc` first writes zeros over exactly `layout.size()`
    // bytes of the block the caller owns and is giving up.
    unsafe impl GlobalAlloc for Wiping {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            System.alloc(layout)
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            System.alloc_zeroed(layout)
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            for i in 0..layout.size() {
                core::ptr::write_volatile(ptr.add(i), 0);
            }
            System.dealloc(ptr, layout)
        }
    }
    #[global_allocator]
    static ALLOCATOR: Wiping = Wiping;
}

/// Bytes of stack overwritten after every call. The module's stack is 1 MiB
/// (the linker default for this target) and `sw_call` is entered by the host
/// near its top; the signature schemes keep key-dependent temporaries up to
/// a few hundred KiB below that.
#[cfg(target_arch = "wasm32")]
const STACK_SCRUB_BYTES: usize = 896 * 1024;

/// Overwrite the stack region the finished call used: the signature code
/// leaves parts of the secret key in dead stack frames.
#[cfg(target_arch = "wasm32")]
#[inline(never)]
fn scrub_stack() {
    let mut frame = [0u8; STACK_SCRUB_BYTES];
    frame.zeroize();
    core::hint::black_box(&frame);
}
#[cfg(not(target_arch = "wasm32"))]
fn scrub_stack() {}

/// A request or response buffer. Only buffers this function handed out can be
/// read by `sw_call` or released by `sw_free`, so a wrong pointer or length
/// from the host reads and frees nothing.
#[no_mangle]
pub extern "C" fn sw_alloc(len: u32) -> usize {
    if len == 0 || len as usize > MAX_REQUEST {
        return 0;
    }
    BUFFERS.with(|b| {
        let mut map = b.borrow_mut();
        if map.len() >= 4 || map.values().map(|v| v.len()).sum::<usize>() + len as usize > MAX_REQUEST * 2 {
            return 0;
        }
        let mut bytes = vec![0; len as usize].into_boxed_slice();
        let ptr = bytes.as_mut_ptr() as usize;
        map.insert(ptr, bytes);
        ptr
    })
}

#[no_mangle]
pub extern "C" fn sw_free(ptr: usize, len: u32) {
    BUFFERS.with(|b| {
        let mut m = b.borrow_mut();
        if m.get(&ptr).is_some_and(|v| v.len() == len as usize) {
            if let Some(mut v) = m.remove(&ptr) {
                v.zeroize();
            }
        }
    });
}

#[no_mangle]
pub extern "C" fn sw_call(ptr: usize, len: u32) -> u64 {
    let packed = call(ptr, len);
    // Seeded key derivation leaves its ChaCha20 state (keyed with the account
    // seed) in the spare capacity of the shared crate's RNG stack. Entering
    // one scope with a public all-zero seed writes a fresh state over that
    // slot; nothing draws from it, and nothing is signed inside it.
    pqcrypto_internals::with_seeded_rng_scope(&[0u8; 32], || ());
    // After the call's own frames are gone, and after every call: a
    // derivation, a signature and a refusal all leave key-dependent stack.
    scrub_stack();
    packed
}

#[inline(never)]
fn call(ptr: usize, len: u32) -> u64 {
    let request = BUFFERS.with(|b| {
        let mut map = b.borrow_mut();
        let bytes = map.get_mut(&ptr).filter(|v| v.len() == len as usize).ok_or("invalid buffer")?;
        let parsed = serde_json::from_slice::<Value>(bytes).map_err(|_| "invalid json");
        // The request may carry the account phrase: wipe the host's copy in
        // this module's memory as soon as it is parsed.
        bytes.zeroize();
        parsed
    });
    let result = request.and_then(dispatch);
    if result.is_err() {
        PENDING.with(|p| p.set(None));
    }
    let response = match result {
        Ok(r) => json!({"ok": true, "result": r}),
        Err(e) => json!({"ok": false, "error": e}),
    };
    let mut bytes = serde_json::to_vec(&response).unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"encode\"}".to_vec());
    let out = sw_alloc(bytes.len() as u32);
    if out == 0 {
        bytes.zeroize();
        return 0;
    }
    BUFFERS.with(|b| {
        if let Some(buffer) = b.borrow_mut().get_mut(&out) {
            buffer.copy_from_slice(&bytes);
        }
    });
    let n = bytes.len() as u64;
    bytes.zeroize();
    ((out as u64) << 32) | n
}

#[cfg(test)]
mod tests;
