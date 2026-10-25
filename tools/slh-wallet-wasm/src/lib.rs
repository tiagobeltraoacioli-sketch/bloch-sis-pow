//! Browser wallet module for the OPTIONAL HF3 suite 0x0003
//! (SLH-DSA-SHAKE-128s ‖ Falcon-1024).
//!
//! This is a thin JSON shim over the node's own `bloch-crypto`; it contains
//! no cryptography of its own. Every byte it emits comes from
//! `crypto::slhdsa_suite::generate_keypair_from_seed`, `crypto::sign_fitting`
//! and `crypto::address_from_pubkey`, so it is byte-compatible with the node
//! release it is built from by construction. It is a SEPARATE module from the
//! production wallet core (`bloch_wallet_wasm.wasm`, suite 0x0001), which it
//! neither replaces nor touches.
//!
//! ## Consensus status
//!
//! Suite 0x0003 is accepted by consensus only once
//! `bloch_pos_committee::params::HF3_SLH_SUITE_EPOCH` is lowered from
//! `u64::MAX`. Until then funds sent to a 0x0003 address are UNSPENDABLE.
//! This module does not know the chain's gate; the host must obtain it from
//! the chain and refuse to create or pay 0x0003 addresses while it is closed.
//!
//! ## Derivation (independent seed)
//!
//! A vault account has its OWN 24-word BIP39 mnemonic, never the standard
//! account's. `master = BIP39 seed(mnemonic, passphrase = "")` (64 bytes),
//! then the CLI wallet's (P9c) per-index sub-seed
//! `SHA3-256("bloch:hd:suite-0x0003:v1" ‖ master ‖ index LE32)`, then the
//! suite keygen `slhdsa_suite::generate_keypair_from_seed`.
//!
//! ## ABI
//!
//! `sw_alloc(len) -> ptr`, `sw_free(ptr, len)`, `sw_call(ptr, len) -> u64`
//! (`ptr << 32 | len` of a response buffer the host must `sw_free`). Request
//! `{"method": "...", "args": {...}}`; response `{"ok": true, "result": ...}`
//! or `{"ok": false, "error": "..."}`. WASI `random_get` must be a CSPRNG.

use bloch_crypto::crypto::{self, slhdsa_suite};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use zeroize::{Zeroize, Zeroizing};

/// Suite handled by this module.
pub const SUITE: u16 = crypto::SUITE_SLHDSA128S_FALCON1024;
/// Per-index HD sub-seed domain; identical to the CLI wallet (P9c).
pub const SLH_HD_DOMAIN: &[u8] = b"bloch:hd:suite-0x0003:v1";
/// Highest accepted sub-index (exclusive), matching the CLI namespace.
pub const MAX_INDEX: u32 = 0x8000_0000;
/// UX hint only (measured 2026-10-19: 2.5 s median on an idle Xeon).
pub const SIGN_SECONDS_HINT: u32 = 3;
/// Shortest canonical compact Falcon-1024 signature (wire rule 42..=1462).
const MIN_FALCON_SIG_LEN: usize = 42;
const MAX_REQUEST: usize = 1024 * 1024;
const VERSION: &str = "bloch-slh-wallet-wasm 0.1.0 · SLH-DSA-SHAKE-128s‖Falcon-1024 (suite 0x0003)";

/// Public account material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub public_key: Vec<u8>,
    pub address: String,
    pub script_hash: [u8; 32],
}

fn master_seed(mnemonic: &str) -> Result<Zeroizing<[u8; 64]>, &'static str> {
    let m = bip39::Mnemonic::parse_normalized(mnemonic).map_err(|_| "invalid mnemonic")?;
    if m.word_count() != 24 {
        return Err("vault mnemonic must have 24 words");
    }
    Ok(Zeroizing::new(m.to_seed("")))
}

/// Per-index sub-seed (P9c `slh_suite_seed`).
pub fn sub_seed(master: &[u8], index: u32) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    h.update(SLH_HD_DOMAIN);
    h.update(master);
    h.update(index.to_le_bytes());
    Zeroizing::new(h.finalize().into())
}

/// Deterministic keypair `(enveloped pk, enveloped sk)` for `index`.
pub fn keypair(mnemonic: &str, index: u32) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), &'static str> {
    if index >= MAX_INDEX {
        return Err("index out of range");
    }
    let master = master_seed(mnemonic)?;
    let sub = sub_seed(&master[..], index);
    let (pk, sk) = slhdsa_suite::generate_keypair_from_seed(&sub[..]).map_err(|_| "keygen failed")?;
    Ok((pk, Zeroizing::new(sk)))
}

/// Address and script hash of an enveloped public key, exactly as the node.
pub fn account_of(public_key: &[u8], testnet: bool) -> Account {
    Account {
        public_key: public_key.to_vec(),
        address: crypto::address_from_pubkey(public_key, testnet),
        script_hash: Sha3_256::digest(public_key).into(),
    }
}

pub fn account(mnemonic: &str, index: u32, testnet: bool) -> Result<Account, &'static str> {
    let (pk, _sk) = keypair(mnemonic, index)?;
    Ok(account_of(&pk, testnet))
}

/// Sign a message (a 32-byte signing root in every consensus caller) with
/// `crypto::sign_fitting`, i.e. bounded fresh-randomness retry until the
/// enveloped signature is at most `max_len` bytes. The signature is
/// self-verified under `verify_spend(.., true)` before it is released.
pub fn sign(mnemonic: &str, index: u32, expected_public_key: &[u8], message: &[u8], max_len: usize)
    -> Result<Vec<u8>, &'static str>
{
    // The SLH half is fixed-length; below it plus the shortest Falcon draw no
    // retry can ever fit, so refuse without spending 64 slow signatures.
    if max_len < crypto::SUITE_HEADER_LEN + slhdsa_suite::SLHDSA128S_SIG_LEN + MIN_FALCON_SIG_LEN {
        return Err("signature bound unreachable");
    }
    let (pk, sk) = keypair(mnemonic, index)?;
    if pk != expected_public_key {
        return Err("mnemonic does not match the vault account");
    }
    let sig = crypto::sign_fitting(&sk[..], message, max_len).map_err(|_| "signing failed")?;
    if !crypto::verify_spend(&pk, message, &sig, true) {
        return Err("self-verification failed");
    }
    Ok(sig)
}

fn new_mnemonic() -> Result<Zeroizing<String>, &'static str> {
    use rand::RngCore as _;
    let mut entropy = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(&mut entropy[..]);
    let m = bip39::Mnemonic::from_entropy(&entropy[..]).map_err(|_| "entropy rejected")?;
    Ok(Zeroizing::new(m.to_string()))
}

fn arg_str<'a>(a: &'a Value, k: &str) -> Result<&'a str, &'static str> {
    a.get(k).and_then(Value::as_str).ok_or("missing string argument")
}
fn arg_hex(a: &Value, k: &str, max: usize) -> Result<Vec<u8>, &'static str> {
    let s = arg_str(a, k)?;
    if s.len() > max * 2 || s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("invalid hex");
    }
    hex::decode(s).map_err(|_| "invalid hex")
}
fn arg_index(a: &Value) -> Result<u32, &'static str> {
    match a.get("index") {
        None => Ok(0),
        Some(v) => v.as_u64().and_then(|n| u32::try_from(n).ok()).filter(|n| *n < MAX_INDEX).ok_or("invalid index"),
    }
}
fn arg_testnet(a: &Value) -> Result<bool, &'static str> {
    match a.get("testnet") {
        None => Ok(false),
        Some(v) => v.as_bool().ok_or("invalid testnet flag"),
    }
}
fn account_json(acc: &Account) -> Value {
    json!({
        "suite": "0x0003",
        "suiteName": "SLH-DSA-SHAKE-128s+Falcon-1024",
        "address": acc.address,
        "publicKeyHex": hex::encode(&acc.public_key),
        "scriptHashHex": hex::encode(acc.script_hash),
    })
}

/// JSON dispatcher. Secret string arguments are wiped after every call.
pub fn dispatch(mut request: Value) -> Result<Value, &'static str> {
    let result = dispatch_inner(&request);
    if let Some(Value::String(s)) = request.get_mut("args").and_then(|a| a.get_mut("mnemonic")) {
        s.zeroize();
    }
    result
}

fn dispatch_inner(request: &Value) -> Result<Value, &'static str> {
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
        })),
        "new_mnemonic" => {
            let m = new_mnemonic()?;
            Ok(json!({ "mnemonic": m.as_str() }))
        }
        "account_from_mnemonic" => {
            let m = Zeroizing::new(arg_str(a, "mnemonic")?.to_owned());
            Ok(account_json(&account(&m, arg_index(a)?, arg_testnet(a)?)?))
        }
        "sign" => {
            let m = Zeroizing::new(arg_str(a, "mnemonic")?.to_owned());
            let pk = arg_hex(a, "publicKeyHex", 4096)?;
            let msg = arg_hex(a, "messageHex", 64 * 1024)?;
            let max_len = match a.get("maxLen") {
                None => slhdsa_suite::max_slhdsa_suite_signature_len(),
                Some(v) => v.as_u64().and_then(|n| usize::try_from(n).ok()).ok_or("invalid maxLen")?,
            };
            let sig = sign(&m, arg_index(a)?, &pk, &msg, max_len)?;
            Ok(json!({ "signatureHex": hex::encode(&sig), "signatureLen": sig.len() }))
        }
        "verify" => {
            let pk = arg_hex(a, "publicKeyHex", 4096)?;
            let msg = arg_hex(a, "messageHex", 64 * 1024)?;
            let sig = arg_hex(a, "signatureHex", 16 * 1024)?;
            Ok(json!({
                // Cryptographic validity with the HF3 gate open.
                "validWhenActive": crypto::verify_spend(&pk, &msg, &sig, true),
                // Today's context-free verdict (gate closed): false for 0x0003.
                "validWhenInactive": crypto::verify_spend(&pk, &msg, &sig, false),
            }))
        }
        _ => Err("unknown method"),
    }
}

// ── WASM ABI ────────────────────────────────────────────────────────────────

#[cfg(target_arch = "wasm32")]
mod abi {
    use super::*;
    use std::alloc::{alloc, dealloc, Layout};

    #[no_mangle]
    pub extern "C" fn sw_alloc(len: u32) -> u32 {
        if len == 0 || len as usize > MAX_REQUEST * 32 {
            return 0;
        }
        match Layout::from_size_align(len as usize, 1) {
            Ok(l) => unsafe { alloc(l) as u32 },
            Err(_) => 0,
        }
    }

    #[no_mangle]
    pub extern "C" fn sw_free(ptr: u32, len: u32) {
        if ptr == 0 || len == 0 {
            return;
        }
        if let Ok(l) = Layout::from_size_align(len as usize, 1) {
            unsafe {
                std::ptr::write_bytes(ptr as *mut u8, 0, len as usize);
                dealloc(ptr as *mut u8, l)
            }
        }
    }

    #[no_mangle]
    pub extern "C" fn sw_call(ptr: u32, len: u32) -> u64 {
        let response = if ptr == 0 || len == 0 || len as usize > MAX_REQUEST {
            json!({"ok": false, "error": "request size"})
        } else {
            let input = unsafe { std::slice::from_raw_parts_mut(ptr as *mut u8, len as usize) };
            let parsed = serde_json::from_slice::<Value>(input);
            input.zeroize();
            match parsed {
                Ok(req) => match dispatch(req) {
                    Ok(r) => json!({"ok": true, "result": r}),
                    Err(e) => json!({"ok": false, "error": e}),
                },
                Err(_) => json!({"ok": false, "error": "invalid json"}),
            }
        };
        let mut bytes = serde_json::to_vec(&response).unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"encode\"}".to_vec());
        let out = sw_alloc(bytes.len() as u32);
        if out == 0 {
            bytes.zeroize();
            return 0;
        }
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out as *mut u8, bytes.len()) };
        let n = bytes.len() as u64;
        bytes.zeroize();
        ((out as u64) << 32) | n
    }
}

#[cfg(test)]
mod tests;
