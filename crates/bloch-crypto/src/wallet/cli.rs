//! bloch-wallet — Bloch-SIS Protocol CLI Wallet
//! Colors: amber accent · green success · red error · muted gray

use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};

// ── ANSI colors ───────────────────────────────────────────────────────────────
const AMBER:   &str = "\x1b[38;5;214m";   // #EF9F27 equivalent
const GREEN:   &str = "\x1b[38;5;71m";    // #639922 equivalent
const RED:     &str = "\x1b[38;5;167m";   // #E24B4A equivalent
const MUTED:   &str = "\x1b[38;5;245m";   // gray secondary
const BOLD:    &str = "\x1b[1m";
const DIM:     &str = "\x1b[2m";
const RESET:   &str = "\x1b[0m";

// The `disclose` command documents index zero as the base single-key wallet
// address. Keep that product policy explicit instead of inheriting a public
// compatibility wrapper's default convention.
const CLI_DISCLOSURE_KEY_CONVENTION:
    crate::wallet::disclosure::DisclosureKeyConvention =
    crate::wallet::disclosure::DisclosureKeyConvention::SingleKeyWallet;

// Verified bundles have bounded entry counts and bounded text/key/signature
// fields; 64 MiB leaves ample headroom over the ordinary serialization of
// those bounded typed fields. Keep the CLI file read itself bounded too,
// before JSON allocates its fields.
const CLI_DISCLOSURE_FILE_LIMIT: usize = crate::util::DEFAULT_WALLET_FILE_LIMIT;

fn amber(s: &str)  -> String { format!("{}{}{}", AMBER, s, RESET) }
fn green(s: &str)  -> String { format!("{}{}{}", GREEN, s, RESET) }
fn red(s: &str)    -> String { format!("{}{}{}", RED, s, RESET) }
fn muted(s: &str)  -> String { format!("{}{}{}", MUTED, s, RESET) }
fn bold(s: &str)   -> String { format!("{}{}{}", BOLD, s, RESET) }
fn dim(s: &str)    -> String { format!("{}{}{}", DIM, s, RESET) }

fn banner() {
    println!();
    println!("  {}◆{}  {} B L O C H {}  {}◆{}",
        AMBER, RESET, BOLD, RESET, AMBER, RESET);
    println!("  {}Hybrid signatures: ML-DSA-65 + Falcon-1024 · SHA3-256{}",
        MUTED, RESET);
    println!("  {}Keystore encryption: AES-256-GCM · Argon2id{}", MUTED, RESET);
    println!();
}

fn ok(msg: &str) {
    println!("  {} {}", green("✓"), msg);
}

fn err(msg: &str) -> ! {
    println!("  {} {}", red("✗"), msg);
    std::process::exit(1);
}

fn label(k: &str, v: &str) {
    println!("  {:<14} {}", muted(k), v);
}

// ── CLI ────────────────────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(name = "bloch-wallet")]
#[command(about = "Bloch Protocol Wallet — hybrid ML-DSA-65 + Falcon-1024 signatures")]
#[command(version)]
#[command(disable_help_flag = false)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    #[arg(long, global = true)]
    testnet: bool,
    #[arg(long, global = true, default_value = "http://127.0.0.1:16210")]
    rpc: String,
    /// Allow `--rpc` to name a host that is not this machine. The transport is
    /// plain HTTP with no authentication: anyone on the path can read the
    /// request and forge the node's answers, including the UTXO values that
    /// `send` computes change from.
    #[arg(long, global = true)]
    allow_insecure_rpc: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a new keypair and encrypted keystore
    New {
        #[arg(long, default_value = "./bloch-wallet.json")]
        output: PathBuf,
        /// Replace whatever already exists at --output. Without this flag
        /// `new` refuses when the destination exists: the keystore that is
        /// replaced is destroyed, and so is the only copy of its key unless
        /// you kept another.
        #[arg(long)]
        overwrite_existing_keystore: bool,
    },
    /// Show address of a keystore
    Address { keystore: PathBuf },
    /// Show public key (hex)
    Pubkey { keystore: PathBuf },
    /// Check balance via RPC
    Balance { address: String },
    /// Build, sign, and broadcast a transaction
    Send {
        keystore: PathBuf,
        to:       String,
        amount:   String,
        #[arg(long, default_value = "0.0001")]
        fee:      String,
    },
    /// Sign a message (domain-separated digest — see `verify-message`)
    Sign { keystore: PathBuf, message: String },
    /// Verify a signature produced by `sign` against a public key
    VerifyMessage {
        /// Signer's public key, hex-encoded (see the `pubkey` command).
        pubkey: String,
        /// The exact message text that was signed.
        message: String,
        /// The signature, hex-encoded.
        signature: String,
        /// Require suite envelopes and canonical signature encoding.
        #[arg(long)]
        canonical: bool,
    },
    /// P4.3 — Create a signed selective-disclosure bundle (view/audit key).
    /// Prompts for the BIP39 seed phrase; discloses ONLY the given receive
    /// indices (0 = base address). The bundle contains public data + signatures
    /// only — never the seed or any secret key.
    Disclose {
        /// Comma-separated receive indices, e.g. "0,2,5"
        indices: String,
        /// What this disclosure is for (bound into the signatures)
        #[arg(long)]
        purpose: String,
        /// Who this disclosure is addressed to (bound in; verifiers must check it)
        #[arg(long)]
        audience: String,
        #[arg(long, default_value = "./bloch-disclosure.json")]
        output: PathBuf,
    },
    /// Verify a disclosure bundle OFFLINE (no node needed)
    VerifyBundle {
        bundle: PathBuf,
        /// Require suite envelopes and canonical Falcon encoding.
        #[arg(long)]
        canonical: bool,
    },
    /// Watch-only audit: verify a bundle, then sum balances over its addresses
    Watch {
        bundle: PathBuf,
        /// Require suite envelopes and canonical Falcon encoding.
        #[arg(long)]
        canonical: bool,
    },
}

pub fn main() {
    let cli = Cli::parse();
    banner();

    match cli.cmd {

        Cmd::New { output, overwrite_existing_keystore } => {
            // Before any key is generated and before any prompt: running
            // `new` twice in one directory must not destroy the first key.
            if let Some(refusal) = keystore_destination_refusal(&output, overwrite_existing_keystore) {
                err(&refusal);
            }
            println!("  {}Generating hybrid ML-DSA-65 + Falcon-1024 keypair...{}", MUTED, RESET);
            println!("  {}(post-quantum key generation may take a moment){}",
                DIM, RESET);
            println!();

            let kp = crate::wallet::generate_keypair(cli.testnet);

            println!("  {} {}", amber("address"), bold(&kp.address));
            println!();
            label("pubkey size",  &format!("{} bytes", kp.public_key.len()));
            label("privkey size", &format!("{} bytes (never share!)", kp.private_key.len()));
            label("algorithm",    "ML-DSA-65 + Falcon-1024 (hybrid)");
            label("network",      if cli.testnet { "testnet" } else { "mainnet" });
            println!();

            let pw = prompt_new_password();
            println!();
            let saved = save_new_keystore(&kp, &output, &pw, overwrite_existing_keystore);
            drop(pw);
            match saved {
                Ok(()) => {
                    ok(&format!("Keystore saved: {}", amber(&output.display().to_string())));
                    println!();
                    println!("  {}Keep your password safe — it cannot be recovered.{}",
                        MUTED, RESET);
                }
                Err(e) => err(&format!("Save failed: {}", e)),
            }
        }

        Cmd::Address { keystore } => {
            let kp = load_kp(&keystore);
            println!("  {}", amber(&kp.address));
        }

        Cmd::Pubkey { keystore } => {
            let kp = load_kp(&keystore);
            let hex = hex::encode(&kp.public_key);
            // Public-key export must include every byte for native script hashing.
            println!("{hex}");
        }

        Cmd::Balance { address } => {
            print!("  {}querying node...{}\r", MUTED, RESET);
            let resp = rpc_call(&cli.rpc, cli.allow_insecure_rpc, "getbalance",
                serde_json::json!([address]));

            match resp.get("error") {
                Some(e) => err(&format!("RPC error: {}", e)),
                None => {
                    // R3: satoshi amounts are decimal strings on the V4 wire,
                    // numbers on the G3 wire — `sat_u64` reads both.
                    let sats = crate::wallet::sat_u64(&resp["satoshis"]).unwrap_or(0);
                    let bloch = sats as f64 / 1e8;
                    let utxos = resp["utxo_count"].as_u64().unwrap_or(0);

                    println!();
                    println!("  {} {}", amber("balance"),
                        bold(&format!("{:.8} BLOCH", bloch)));
                    println!();
                    label("satoshis",   &format!("{}", sats));
                    label("utxos",      &format!("{}", utxos));
                    label("address",    &dim(&address));
                }
            }
        }

        Cmd::Send { keystore, to, amount, fee } => {
            let kp          = load_kp(&keystore);
            let amount_sats = checked_cli_satoshis(&amount, false).unwrap_or_else(|message| err(message));
            let fee_sats = checked_cli_satoshis(&fee, true).unwrap_or_else(|message| err(message));
            let total_needed = amount_sats.checked_add(fee_sats)
                .unwrap_or_else(|| err("amount plus fee exceeds u64"));
            let to_hex = checked_destination(&to, &kp.address).unwrap_or_else(|message| err(&message));

            println!("  {}transaction preview{}", BOLD, RESET);
            println!();
            label("from",   &kp.address);
            label("to",     &to);
            label("amount", &format!("{} BLOCH  {}({} sats){}",
                amount, MUTED, amount_sats, RESET));
            label("fee",    &format!("{} BLOCH", fee));
            println!();

            // 1. Fetch UTXOs via getutxos (returns full UTXO list for coin selection)
            print!("  {}fetching UTXOs...{}\r", MUTED, RESET);
            let resp = rpc_call(&cli.rpc, cli.allow_insecure_rpc, "getutxos",
                serde_json::json!([kp.address]));

            if let Some(e) = resp.get("error") {
                if !e.is_null() {
                    err(&format!("RPC error: {}", e));
                }
            }

            let avail = crate::wallet::sat_u64(&resp["satoshis"]).unwrap_or(0);
            let utxo_count = resp["utxo_count"].as_u64().unwrap_or(0);
            if avail < total_needed {
                err(&format!("Insufficient funds: have {:.8} BLOCH ({} UTXOs), need {:.8} BLOCH",
                    avail as f64 / 1e8, utxo_count,
                    total_needed as f64 / 1e8));
            }

            // 2. Parse UTXOs from getutxos response
            let available_utxos = parse_send_utxos(&resp)
                .unwrap_or_else(|message| err(message));

            if available_utxos.is_empty() {
                err("No UTXOs returned by node — cannot build transaction");
            }

            ok(&format!("{} UTXOs available ({:.8} BLOCH)",
                available_utxos.len(), avail as f64 / 1e8));


            let tx = match crate::wallet::TxBuilder::build(&kp, &available_utxos, &to_hex, amount_sats, fee_sats) {
                Ok(t)  => t,
                Err(e) => { err(&format!("Build failed: {}", e)) }
            };

            let txid = tx.txid();
            ok(&format!("Transaction built — txid: {}", amber(&hex::encode(txid))));
            label("inputs",  &format!("{}", tx.inputs.len()));
            label("outputs", &format!("{}", tx.outputs.len()));
            label("sig size",&format!("{} bytes", tx.inputs[0].script_sig.len()));
            println!();

            // 5. Serialize and broadcast via sendrawtransaction
            // Sprint 1.d: Bitcoin-format wire (replaces bincode).
            // include_script_sig=true — the signature bytes must travel
            // with the tx so the node can verify.
            let raw = tx.to_stratum_bytes(true);

            print!("  {}broadcasting via sendrawtransaction...{}\r", MUTED, RESET);
            let resp2 = rpc_call(&cli.rpc, cli.allow_insecure_rpc, "sendrawtransaction",
                serde_json::json!([hex::encode(&raw)]));

            match resp2.get("error") {
                Some(e) if !e.is_null() => err(&format!("Broadcast failed: {}", e)),
                _ => {
                    ok("Broadcast accepted by node");
                    println!();
                    println!("  {} {}", amber("txid"), bold(&hex::encode(txid)));
                }
            }
        }

        Cmd::Disclose { indices, purpose, audience, output } => {
            let idx: Vec<u32> = match indices.split(',')
                .map(|s| s.trim().parse::<u32>())
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(v) if !v.is_empty() => v,
                _ => { err("indices must be a comma-separated list of numbers, e.g. 0,2,5") }
            };

            println!("  {}Selective disclosure — reveals ONLY the listed indices.{}", MUTED, RESET);
            println!("  {}The bundle proves control of those addresses; it cannot and{}", DIM, RESET);
            println!("  {}does not prove they are ALL of your addresses (by design).{}", DIM, RESET);
            println!();

            let phrase = prompt_password(&format!("  {}seed phrase:{} ", MUTED, RESET));
            let parsed_seed = crate::wallet::SeedPhrase::parse(&phrase);
            drop(phrase);
            let seed = match parsed_seed {
                Ok(s) => s,
                Err(e) => { err(&format!("Invalid seed phrase: {}", e)) }
            };
            let network = if cli.testnet { crate::address::Network::Testnet }
                          else { crate::address::Network::Mainnet };

            print!("  {}deriving {} keypair(s) + signing (slow: hybrid PQ keygen)...{}\r",
                MUTED, idx.len(), RESET);
            // Disclosure key generation can be slow and derive many children;
            // keep its returned master-seed copy zeroizing for that lifetime.
            let seed_bytes = zeroize::Zeroizing::new(seed.to_seed_bytes());
            let bundle = match crate::wallet::DisclosureBundle::create_with_convention(
                &seed_bytes[..], &idx, network, &purpose, &audience,
                CLI_DISCLOSURE_KEY_CONVENTION)
            {
                Ok(b) => b,
                Err(e) => { err(&format!("Disclosure failed: {}", e)) }
            };
            if let Err(e) = bundle.verify_canonical() {
                err(&format!("Disclosure canonical self-check failed: {}", e));
            }

            let json = serde_json::to_string_pretty(&bundle).unwrap();
            match crate::util::atomic_write(&output, json.as_bytes()) {
                Ok(()) => {
                    ok(&format!("Disclosure bundle saved: {}", amber(&output.display().to_string())));
                    println!();
                    for e in &bundle.entries {
                        label(&format!("index {}", e.index), &e.address);
                    }
                    println!();
                    println!("  {}Share this file with '{}' only — anyone holding it can see{}",
                        MUTED, audience, RESET);
                    println!("  {}these addresses' full on-chain history, forever.{}", MUTED, RESET);
                }
                Err(e) => err(&format!("Save failed: {}", e)),
            }
        }

        Cmd::VerifyBundle { bundle, canonical } => {
            let verified = load_and_verify_bundle(&bundle, canonical);
            ok("bundle signatures + address bindings verified");
            println!();
            label("network",  &format!("{:?}", verified.network));
            label("purpose",  &verified.purpose);
            label("audience", &verified.audience);
            label("created",  &verified.created_at);
            println!();
            for (index, addr) in &verified.addresses {
                label(&format!("index {}", index), &addr.to_string());
            }
            println!();
            println!("  {}Proven: the discloser controls these addresses.{}", MUTED, RESET);
            println!("  {}NOT proven: that these are all of their addresses (selective).{}", DIM, RESET);
            println!("  {}Check the audience field names YOU before trusting the bundle.{}", DIM, RESET);
        }

        Cmd::Watch { bundle, canonical } => {
            let verified = load_and_verify_bundle(&bundle, canonical);
            ok(&format!("bundle verified — {} address(es)", verified.addresses.len()));
            println!();

            let mut total: u64 = 0;
            for (index, addr) in &verified.addresses {
                let addr_str = addr.to_string();
                let resp = rpc_call(&cli.rpc, cli.allow_insecure_rpc, "getbalance", serde_json::json!([addr_str]));
                match resp.get("error") {
                    Some(e) if !e.is_null() =>
                        label(&format!("index {}", index), &red(&format!("RPC error: {}", e))),
                    _ => {
                        let sats = crate::wallet::sat_u64(&resp["satoshis"]).unwrap_or(0);
                        total = total.saturating_add(sats);
                        label(&format!("index {}", index),
                            &format!("{:.8} BLOCH  {}{}{}", sats as f64 / 1e8, DIM, addr_str, RESET));
                    }
                }
            }
            println!();
            println!("  {} {}", amber("disclosed total"),
                bold(&format!("{:.8} BLOCH", total as f64 / 1e8)));
            println!("  {}(total over the DISCLOSED subset only — not a whole-wallet total){}",
                MUTED, RESET);
        }

        Cmd::Sign { keystore, message } => {
            let kp = load_kp(&keystore);
            // A4-M-4 FIX: sign a DOMAIN-SEPARATED digest of the message's raw
            // bytes — NEVER hex-decode user-supplied text first. The old
            // code's `hex::decode(&message).unwrap_or_else(|_| message.into_bytes())`
            // meant a 64-hex-character "message" signed the raw 32 decoded
            // bytes directly: indistinguishable at the signature layer from a
            // tx sighash / disclosure digest / PoS signing root. A "prove you
            // own this address by signing this challenge" phishing prompt
            // could then harvest a valid transaction signature.
            print!("  {}signing message ({} bytes)...{}\r", MUTED, message.len(), RESET);
            match kp.sign_message(message.as_bytes()) {
                Ok(sig) => {
                    ok(&format!("Signature ({} bytes)", sig.len()));
                    println!();
                    let h = hex::encode(&sig);
                    println!("  {}", muted(&h[..64]));
                    println!("  {}...{}", DIM, RESET);
                }
                Err(e) => err(&format!("Sign failed: {}", e)),
            }
        }

        Cmd::VerifyMessage { pubkey, message, signature, canonical } => {
            let pk = match hex::decode(&pubkey) {
                Ok(b) => b,
                Err(e) => { err(&format!("Invalid pubkey hex: {}", e)) }
            };
            let sig = match hex::decode(&signature) {
                Ok(b) => b,
                Err(e) => { err(&format!("Invalid signature hex: {}", e)) }
            };
            // Same domain-separated digest `sign` uses — never hex-decode
            // `message` either; verification must mirror signing exactly.
            if verify_message_with_policy(&pk, message.as_bytes(), &sig, canonical) {
                ok("signature verifies for this message and public key");
            } else {
                err("signature does NOT verify for this message and public key");
            }
        }
    }

    println!();
}

// ── Helpers ────────────────────────────────────────────────────────────────────

fn verify_bundle_with_policy(
    bundle: &crate::wallet::DisclosureBundle,
    canonical: bool,
) -> Result<crate::wallet::VerifiedDisclosure, crate::wallet::DisclosureError> {
    if canonical {
        bundle.verify_canonical()
    } else {
        bundle.verify()
    }
}

fn verify_message_with_policy(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    canonical: bool,
) -> bool {
    if canonical {
        crate::wallet::Keypair::verify_message_canonical(public_key, message, signature)
    } else {
        crate::wallet::Keypair::verify_message(public_key, message, signature)
    }
}

fn load_and_verify_bundle(
    path: &PathBuf,
    canonical: bool,
) -> crate::wallet::VerifiedDisclosure {
    let bundle = match read_disclosure_bundle_with_limit(path, CLI_DISCLOSURE_FILE_LIMIT) {
        Ok(b) => b,
        Err(e) => { err(&e) }
    };
    match verify_bundle_with_policy(&bundle, canonical) {
        Ok(v) => v,
        Err(e) => { err(&format!("Bundle verification FAILED: {}", e)) }
    }
}

fn read_disclosure_bundle_with_limit(
    path: &Path,
    max_bytes: usize,
) -> Result<crate::wallet::DisclosureBundle, String> {
    let bytes = crate::util::read_wallet_file(path, max_bytes).map_err(|error| {
        if error.kind() == std::io::ErrorKind::InvalidData {
            format!("Disclosure bundle exceeds {}-byte input limit", max_bytes)
        } else {
            format!("Cannot read bundle: {}", error)
        }
    })?;
    serde_json::from_slice(&bytes).map_err(|error| format!("Bundle parse failed: {}", error))
}

/// Why `new` must not write to `output`, if it must not: something already
/// has that name and the user did not ask for it to be replaced.
///
/// `new` used to hand the path straight to `atomic_write`, which replaces its
/// target, so a second `new` in the same directory silently destroyed the
/// first keystore and the only copy of its key. The destination is looked at
/// with `symlink_metadata`, so a symlink counts as taken even when it points
/// nowhere, and an error other than "not found" refuses too: a destination
/// that cannot be inspected is not known to be free.
///
/// This is the early, friendly answer (before key generation and the password
/// prompts). The write itself decides again ([`save_new_keystore`]).
fn keystore_destination_refusal(output: &Path, overwrite_existing_keystore: bool) -> Option<String> {
    if overwrite_existing_keystore {
        return None;
    }
    match std::fs::symlink_metadata(output) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Ok(_) => Some(format!(
            "{} already exists. Nothing was generated and the file was not touched. `new` does not \
             replace an existing file: a keystore that is overwritten is gone, with the only copy \
             of its key. Choose another --output or move the file away; to destroy it on purpose \
             pass --overwrite-existing-keystore",
            output.display()
        )),
        Err(error) => Some(format!(
            "cannot tell whether {} already exists ({error}); nothing was generated",
            output.display()
        )),
    }
}

/// Write a newly generated keystore. Without the explicit flag the file is
/// created with create-new semantics (`Keypair::save_encrypted_new`), so a
/// destination that appeared after [`keystore_destination_refusal`] looked,
/// while the key was generated or the password typed, is still not replaced.
fn save_new_keystore(
    keypair: &crate::wallet::Keypair,
    output: &Path,
    password: &str,
    overwrite_existing_keystore: bool,
) -> Result<(), String> {
    if overwrite_existing_keystore {
        keypair.save_encrypted(output, password)
    } else {
        keypair.save_encrypted_new(output, password)
    }
}

fn load_kp(path: &PathBuf) -> crate::wallet::Keypair {
    let pw = prompt_password(&format!("  {}password:{} ", MUTED, RESET));
    let loaded = crate::wallet::Keypair::load_encrypted(path, &pw);
    drop(pw);
    match loaded {
        Ok(kp) => { ok("keystore decrypted"); println!(); kp }
        Err(e) => { err(&format!("Load failed: {}", e)) }
    }
}

fn own_prompt_secret(secret: String) -> zeroize::Zeroizing<String> {
    zeroize::Zeroizing::new(secret)
}

fn prompt_password(prompt: &str) -> zeroize::Zeroizing<String> {
    own_prompt_secret(rpassword::prompt_password(prompt).unwrap_or_default())
}

fn confirmed_prompt_secret(
    password: zeroize::Zeroizing<String>,
    confirmation: zeroize::Zeroizing<String>,
) -> Option<zeroize::Zeroizing<String>> {
    if password.as_str() == confirmation.as_str() {
        Some(password)
    } else {
        None
    }
}

fn prompt_new_password() -> zeroize::Zeroizing<String> {
    loop {
        let pw = own_prompt_secret(rpassword::prompt_password(
            &format!("  {}new password:{} ", MUTED, RESET)
        ).unwrap_or_default());
        if let Err(e) = crate::wallet::validate_password(&pw) {
            println!("  {} {}", red("✗"), muted(&format!("weak password: {}", e)));
            continue;
        }
        // `save_encrypted` also enforces `encryption::validate_password_strength`
        // (length + breach denylist) — check it here too so a rejected
        // password re-prompts instead of failing the whole `New` command.
        if let Err(e) = crate::wallet::encryption::validate_password_strength(&pw) {
            println!("  {} {}", red("✗"), muted(&format!("weak password: {}", e)));
            continue;
        }
        let pw2 = own_prompt_secret(rpassword::prompt_password(
            &format!("  {}confirm:     {} ", MUTED, RESET)
        ).unwrap_or_default());
        if let Some(confirmed) = confirmed_prompt_secret(pw, pw2) {
            return confirmed;
        }
        println!("  {} {}", red("✗"), muted("passwords do not match"));
    }
}

/// Whether an RPC authority (`host:port`, `[v6]:port` or a bare host) names
/// this machine: `localhost` or a loopback IP literal. Names are not resolved,
/// so a hostname that merely resolves to loopback does not count.
fn rpc_authority_is_loopback(authority: &str) -> bool {
    let host = if let Some(rest) = authority.strip_prefix('[') {
        match rest.split_once(']') {
            // Only `[v6]` or `[v6]:port`. Anything else after the bracket
            // (`[::1].evil.example:80`) is a hostname the resolver would look
            // up, not this machine (audit of 2026-11-26).
            Some((host, after))
                if after.is_empty()
                    || after.strip_prefix(':').is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())) =>
            {
                host
            }
            _ => return false,
        }
    } else {
        match authority.rsplit_once(':') {
            // More than one colon without brackets is a bare IPv6 literal.
            Some((host, _)) if !host.contains(':') => host,
            _ => authority,
        }
    };
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The RPC transport is unauthenticated plain HTTP, so by default it is only
/// used towards this machine; anything else needs `--allow-insecure-rpc`.
fn checked_rpc_authority(endpoint: &str, allow_insecure: bool) -> Result<&str, String> {
    let authority = endpoint.strip_prefix("http://").unwrap_or(endpoint).trim_end_matches('/');
    if allow_insecure || rpc_authority_is_loopback(authority) {
        Ok(authority)
    } else {
        Err(format!(
            "refusing plain-HTTP RPC to `{authority}`: it is not a loopback address, and this \
             transport has no TLS and no authentication (a forged getutxos answer makes `send` \
             overpay the fee). Use a local node or a local tunnel, or pass --allow-insecure-rpc"
        ))
    }
}

fn rpc_call(endpoint: &str, allow_insecure: bool, method: &str, params: serde_json::Value) -> serde_json::Value {
    let authority = match checked_rpc_authority(endpoint, allow_insecure) {
        Ok(authority) => authority,
        Err(message) => err(&message),
    };
    crate::wallet::http_rpc::call(authority, method, &params, None)
        .unwrap_or_else(|error| serde_json::json!({"error":error}))
}

// Parse once from the original CLI token: no float may choose the spend amount.
fn checked_cli_satoshis(value: &str, allow_zero: bool) -> Result<u64, &'static str> {
    let satoshis = crate::wallet::parse_bloch_satoshis(value)?;
    if !allow_zero && satoshis == 0 { return Err("payment must contain at least one satoshi"); }
    Ok(satoshis)
}

fn checked_destination(destination: &str, source: &str) -> Result<String, String> {
    let destination = crate::address::Address::parse(destination).map_err(|_| "invalid destination address".to_string())?;
    let source = crate::address::Address::parse(source).map_err(|_| "invalid wallet address".to_string())?;
    if destination.network() != source.network() { return Err("destination address network differs from wallet".into()); }
    Ok(hex::encode(destination.hash()))
}

fn parse_send_utxos(response: &serde_json::Value) -> Result<Vec<(Vec<u8>, u32, crate::core::TxOutput)>, &'static str> {
    let rows = response["utxos"].as_array().ok_or("RPC response missing UTXO array")?;
    rows.iter().map(|row| {
        let txid = hex::decode(row["txid"].as_str().ok_or("UTXO missing transaction ID")?)
            .map_err(|_| "invalid UTXO transaction ID hex")?;
        if txid.len() != 32 { return Err("UTXO transaction ID must contain 32 bytes"); }
        let index = row["index"].as_u64().and_then(|value| u32::try_from(value).ok())
            .ok_or("UTXO index must fit u32")?;
        let value = crate::wallet::sat_u64(&row["value"]).ok_or("invalid UTXO value")?;
        let script_pubkey = hex::decode(row["script_pubkey"].as_str().ok_or("UTXO missing script")?)
            .map_err(|_| "invalid UTXO script hex")?;
        Ok((txid, index, crate::core::TxOutput { value, script_pubkey }))
    }).collect()
}

/// `new` never replaces an existing keystore unless told to, in so many
/// words. Before this, a second `new` in one directory destroyed the first
/// key (the default --output is a fixed name).
#[cfg(test)]
mod new_keystore_destination_tests {
    use super::*;

    const PASSWORD: &str = "correct-horse-battery-9!";

    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir).unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn new_refuses_an_existing_destination_and_leaves_it_untouched() {
        let dir = tempfile::TempDir::new().unwrap();
        let output = dir.path().join("bloch-wallet.json");
        let first = b"{\"the\":\"only copy of the first key\"}";
        std::fs::write(&output, first).unwrap();

        // The early answer, given before a key is generated or a password asked.
        let refusal = keystore_destination_refusal(&output, false).expect("an existing file is refused");
        assert!(refusal.contains("already exists"), "{refusal}");
        assert!(refusal.contains("--overwrite-existing-keystore"), "{refusal}");
        assert!(refusal.contains("was not touched"), "{refusal}");

        // The write decides again by itself (a file that appeared after the
        // early look), and the first keystore is byte-for-byte what it was.
        let second = crate::wallet::generate_keypair(true);
        let refused = save_new_keystore(&second, &output, PASSWORD, false).unwrap_err();
        assert!(refused.contains("already exists"), "{refused}");
        assert_eq!(std::fs::read(&output).unwrap(), first);
        assert_eq!(names_in(dir.path()), ["bloch-wallet.json"], "no temp file left behind");
    }

    #[test]
    fn new_succeeds_on_a_fresh_path() {
        let dir = tempfile::TempDir::new().unwrap();
        let output = dir.path().join("bloch-wallet.json");
        assert_eq!(keystore_destination_refusal(&output, false), None);
        let keypair = crate::wallet::generate_keypair(true);
        save_new_keystore(&keypair, &output, PASSWORD, false).unwrap();
        let loaded = crate::wallet::Keypair::load_encrypted(&output, PASSWORD).unwrap();
        assert_eq!(loaded.address, keypair.address);
        assert_eq!(loaded.public_key, keypair.public_key);
        assert_eq!(names_in(dir.path()), ["bloch-wallet.json"]);
    }

    #[test]
    fn new_replaces_an_existing_keystore_only_with_the_explicit_flag() {
        let dir = tempfile::TempDir::new().unwrap();
        let output = dir.path().join("bloch-wallet.json");
        let first = crate::wallet::generate_keypair(true);
        save_new_keystore(&first, &output, PASSWORD, false).unwrap();

        let second = crate::wallet::generate_keypair(true);
        assert_ne!(first.address, second.address);
        assert!(keystore_destination_refusal(&output, false).is_some());
        assert!(save_new_keystore(&second, &output, PASSWORD, false).is_err());
        assert_eq!(crate::wallet::Keypair::load_encrypted(&output, PASSWORD).unwrap().address, first.address);

        assert_eq!(keystore_destination_refusal(&output, true), None);
        save_new_keystore(&second, &output, PASSWORD, true).unwrap();
        assert_eq!(crate::wallet::Keypair::load_encrypted(&output, PASSWORD).unwrap().address, second.address);
    }

    /// `Path::exists` follows symlinks and calls a dangling one absent; the
    /// name is taken all the same, and a directory is not a free name either.
    #[cfg(unix)]
    #[test]
    fn a_dangling_symlink_or_a_directory_at_the_destination_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let link = dir.path().join("bloch-wallet.json");
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &link).unwrap();
        assert!(!link.exists());
        assert!(keystore_destination_refusal(&link, false).is_some());
        let directory = dir.path().join("a-directory");
        std::fs::create_dir(&directory).unwrap();
        assert!(keystore_destination_refusal(&directory, false).is_some());
    }

    #[test]
    fn the_overwrite_flag_is_off_unless_spelled_out() {
        let plain = Cli::try_parse_from(["postern-wallet", "new"]).unwrap();
        assert!(matches!(plain.cmd, Cmd::New { overwrite_existing_keystore: false, .. }));
        let explicit = Cli::try_parse_from(["postern-wallet", "new", "--overwrite-existing-keystore"]).unwrap();
        assert!(matches!(explicit.cmd, Cmd::New { overwrite_existing_keystore: true, .. }));
        // No short or vague spelling destroys a key.
        for vague in ["--force", "-f", "--overwrite", "--yes"] {
            assert!(Cli::try_parse_from(["postern-wallet", "new", vague]).is_err(), "{vague}");
        }
    }
}

#[cfg(test)]
mod audit_cli_input_tests {
    use super::*;

    #[test]
    fn rpc_to_a_non_loopback_host_needs_the_explicit_flag() {
        for local in ["127.0.0.1:16210", "127.9.9.9:1", "localhost:16210", "LOCALHOST", "[::1]:16210", "::1"] {
            assert!(rpc_authority_is_loopback(local), "{local}");
        }
        for remote in [
            "10.0.0.5:16210", "node.example:16210", "0.0.0.0:16210", "[2001:db8::1]:16210",
            "localhost.example:16210", "127.0.0.1.example:16210", "[::1", "",
            "[::1].evil.example:80", "[::1]evil", "[::1]:", "[::1]:80x", "[::1]:80:90",
        ] {
            assert!(!rpc_authority_is_loopback(remote), "{remote}");
        }
        assert_eq!(checked_rpc_authority("http://127.0.0.1:16210/", false), Ok("127.0.0.1:16210"));
        assert!(checked_rpc_authority("http://10.0.0.5:16210", false)
            .unwrap_err()
            .contains("--allow-insecure-rpc"));
        assert_eq!(checked_rpc_authority("http://10.0.0.5:16210", true), Ok("10.0.0.5:16210"));
    }
    use crate::address::{Address, Network};
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use sha3::{Digest, Sha3_256};
    use zeroize::Zeroize;

    #[test]
    fn cli_prompt_secret_owner_preserves_content_and_zeroizes_while_live() {
        let mut secret = own_prompt_secret(String::from("abandon abandon secret"));
        assert!(std::mem::needs_drop::<zeroize::Zeroizing<String>>());
        assert_eq!(secret.as_str(), "abandon abandon secret");
        secret.zeroize();
        assert!(secret.is_empty());
    }

    #[test]
    fn new_password_confirmation_preserves_only_an_exact_zeroizing_owner() {
        let password = own_prompt_secret(String::from("correct-horse-battery-9!"));
        let confirmation = own_prompt_secret(String::from("correct-horse-battery-9!"));
        let mut confirmed = confirmed_prompt_secret(password, confirmation).unwrap();
        assert!(std::mem::needs_drop::<zeroize::Zeroizing<String>>());
        assert_eq!(confirmed.as_str(), "correct-horse-battery-9!");

        assert!(confirmed_prompt_secret(
            own_prompt_secret(String::from("correct-horse-battery-9!")),
            own_prompt_secret(String::from("wrong-confirmation")),
        ).is_none());

        confirmed.zeroize();
        assert!(confirmed.is_empty());
    }

    #[test]
    fn cli_disclosure_uses_explicit_single_key_convention() {
        use crate::wallet::disclosure::{
            keypair_at_with_convention, DisclosureKeyConvention,
        };

        assert_eq!(
            CLI_DISCLOSURE_KEY_CONVENTION,
            DisclosureKeyConvention::SingleKeyWallet,
        );

        let seed = [0x47; 64];
        let (base_public, base_secret) =
            crate::crypto::generate_keypair_from_seed(&seed[..32]).unwrap();
        let _base_secret = zeroize::Zeroizing::new(base_secret);
        let (cli_zero_public, cli_zero_secret) = keypair_at_with_convention(
            &seed,
            0,
            CLI_DISCLOSURE_KEY_CONVENTION,
        )
        .unwrap();
        let _cli_zero_secret = zeroize::Zeroizing::new(cli_zero_secret);
        let (hd_zero_public, hd_zero_secret) = keypair_at_with_convention(
            &seed,
            0,
            DisclosureKeyConvention::HdWalletV3,
        )
        .unwrap();
        let _hd_zero_secret = zeroize::Zeroizing::new(hd_zero_secret);

        assert_eq!(cli_zero_public, base_public);
        assert_ne!(cli_zero_public, hd_zero_public);

        let (cli_child_public, cli_child_secret) = keypair_at_with_convention(
            &seed,
            7,
            CLI_DISCLOSURE_KEY_CONVENTION,
        )
        .unwrap();
        let _cli_child_secret = zeroize::Zeroizing::new(cli_child_secret);
        let (hd_child_public, hd_child_secret) = keypair_at_with_convention(
            &seed,
            7,
            DisclosureKeyConvention::HdWalletV3,
        )
        .unwrap();
        let _hd_child_secret = zeroize::Zeroizing::new(hd_child_secret);

        assert_eq!(cli_child_public, hd_child_public);
    }

    #[test]
    fn cli_disclosure_file_budget_accepts_exact_limit_and_rejects_one_more_byte() {
        let bundle = crate::wallet::DisclosureBundle {
            version: crate::wallet::disclosure::DISCLOSURE_VERSION,
            network: "testnet".into(),
            purpose: "budget fixture".into(),
            audience: "auditor".into(),
            created_at: "2026-09-19T00:00:00Z".into(),
            entries: Vec::new(),
        };
        let mut bytes = serde_json::to_vec(&bundle).unwrap();
        let exact_limit = bytes.len() + 32;
        bytes.resize(exact_limit, b' ');

        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), &bytes).unwrap();
        let parsed = read_disclosure_bundle_with_limit(file.path(), exact_limit).unwrap();
        assert_eq!(parsed.purpose, bundle.purpose);

        bytes.push(b' ');
        std::fs::write(file.path(), &bytes).unwrap();
        let error = read_disclosure_bundle_with_limit(file.path(), exact_limit).unwrap_err();
        assert_eq!(
            error,
            format!("Disclosure bundle exceeds {}-byte input limit", exact_limit),
        );
        assert!(!error.contains("Bundle parse failed"));
    }

    #[test]
    fn cli_amount_refuses_nonfinite_negative_saturating_and_zero_payment() {
        for value in ["NaN", "inf", "-inf", "-1", "1e30"] {
            assert!(checked_cli_satoshis(value, true).is_err());
        }
        assert!(checked_cli_satoshis("0", false).is_err());
        assert!(checked_cli_satoshis("0.000000001", false).is_err());
        assert_eq!(checked_cli_satoshis("0", true), Ok(0));
        assert_eq!(checked_cli_satoshis("1.25", false), Ok(125_000_000));
        assert_eq!(checked_cli_satoshis("0.00000001", false), Ok(1));
    }

    #[test]
    fn clap_preserves_exact_amount_and_fee_tokens() {
        let cli = Cli::try_parse_from(["postern-wallet", "send", "wallet.json", "recipient",
            "90071992.54740993", "--fee", "0.00000001"]).unwrap();
        match cli.cmd {
            Cmd::Send { amount, fee, .. } => {
                assert_eq!(checked_cli_satoshis(&amount, false).unwrap(), 9_007_199_254_740_993);
                assert_eq!(checked_cli_satoshis(&fee, true).unwrap(), 1);
            }
            _ => panic!("expected send command"),
        }
    }

    #[test]
    fn cli_destination_preserves_network_before_converting_to_hash() {
        let main = Address::from_hash([1; 20], Network::Mainnet).to_string();
        let test = Address::from_hash([1; 20], Network::Testnet).to_string();
        assert!(checked_destination(&main, &test).is_err());
        assert!(checked_destination(&test, &main).is_err());
        assert_eq!(checked_destination(&main, &main).unwrap(), "01".repeat(20));
        assert!(checked_destination("invalid", &main).is_err());
    }

    #[test]
    fn cli_utxo_parser_refuses_invalid_rows_without_silent_filtering() {
        let row = serde_json::json!({"txid": "ab".repeat(32), "index": u32::MAX,
            "value": "9007199254740993", "script_pubkey": "cd".repeat(20)});
        let parsed = parse_send_utxos(&serde_json::json!({"utxos": [row.clone()]})).unwrap();
        assert_eq!(parsed[0].1, u32::MAX);
        assert_eq!(parsed[0].2.value, 9_007_199_254_740_993);
        for invalid in [serde_json::json!(4294967296u64), serde_json::json!(-1), serde_json::json!(1.5)] {
            let mut bad = row.clone(); bad["index"] = invalid;
            assert!(parse_send_utxos(&serde_json::json!({"utxos": [row.clone(), bad]})).is_err());
        }
        let mut bad = row; bad["txid"] = serde_json::json!("ab");
        assert!(parse_send_utxos(&serde_json::json!({"utxos": [bad]})).is_err());
        assert!(parse_send_utxos(&serde_json::json!({})).is_err());
    }

    #[test]
    fn canonical_bundle_flag_is_opt_in_and_rejects_raw_signature_fallback() {
        let default_cli = Cli::try_parse_from([
            "postern-wallet",
            "verify-bundle",
            "disclosure.json",
        ])
        .unwrap();
        assert!(matches!(
            default_cli.cmd,
            Cmd::VerifyBundle {
                canonical: false,
                ..
            }
        ));
        let strict_cli = Cli::try_parse_from([
            "postern-wallet",
            "verify-bundle",
            "disclosure.json",
            "--canonical",
        ])
        .unwrap();
        assert!(matches!(
            strict_cli.cmd,
            Cmd::VerifyBundle {
                canonical: true,
                ..
            }
        ));
        let default_watch = Cli::try_parse_from([
            "postern-wallet",
            "watch",
            "disclosure.json",
        ])
        .unwrap();
        assert!(matches!(
            default_watch.cmd,
            Cmd::Watch {
                canonical: false,
                ..
            }
        ));
        let strict_watch = Cli::try_parse_from([
            "postern-wallet",
            "watch",
            "disclosure.json",
            "--canonical",
        ])
        .unwrap();
        assert!(matches!(
            strict_watch.cmd,
            Cmd::Watch {
                canonical: true,
                ..
            }
        ));

        let seed = [62u8; 64];
        let mut bundle = (0..8)
            .map(|_| {
                crate::wallet::DisclosureBundle::create(
                    &seed,
                    &[0],
                    Network::Testnet,
                    "wave-62 product policy",
                    "release auditor",
                )
                .unwrap()
            })
            .find(|candidate| {
                let signature = B64.decode(&candidate.entries[0].sig_b64).unwrap();
                !signature[crate::crypto::SUITE_HEADER_LEN..].starts_with(&[0xb1, 0x0c])
            })
            .expect("fixture signature body must not mimic the suite magic");

        assert!(verify_bundle_with_policy(&bundle, false).is_ok());
        assert!(verify_bundle_with_policy(&bundle, true).is_ok());
        let signature = B64.decode(&bundle.entries[0].sig_b64).unwrap();
        bundle.entries[0].sig_b64 = B64.encode(
            &signature[crate::crypto::SUITE_HEADER_LEN..],
        );

        assert!(
            verify_bundle_with_policy(&bundle, false).is_ok(),
            "default CLI policy must preserve historical raw fallback"
        );
        assert!(matches!(
            verify_bundle_with_policy(&bundle, true),
            Err(crate::wallet::DisclosureError::SignatureInvalid { index: 0 })
        ));
    }

    #[test]
    fn canonical_message_flag_routes_genuine_magic_prefixed_fixture() {
        let default_cli = Cli::try_parse_from([
            "postern-wallet",
            "verify-message",
            "00",
            "wave-66-message",
            "00",
        ])
        .unwrap();
        assert!(matches!(
            default_cli.cmd,
            Cmd::VerifyMessage {
                canonical: false,
                ..
            }
        ));
        let strict_cli = Cli::try_parse_from([
            "postern-wallet",
            "verify-message",
            "00",
            "wave-66-message",
            "00",
            "--canonical",
        ])
        .unwrap();
        assert!(matches!(
            strict_cli.cmd,
            Cmd::VerifyMessage {
                canonical: true,
                ..
            }
        ));

        const SEARCH_COUNTER: u64 = 44_970;
        const SIGNING_SEED_HEX: &str =
            "350dedd0a2e98668324887e0a2ee89384f8f4d4e4fba79224f3eba885ac2bd74";
        let (enveloped_pk, enveloped_sk) =
            crate::crypto::generate_keypair_from_seed(&[0x66; 32]).unwrap();
        let mut h = Sha3_256::new();
        h.update(b"bloch/wallet-message/cr10/signing-rng/v1");
        h.update(SEARCH_COUNTER.to_le_bytes());
        let signing_seed: [u8; 32] = h.finalize().into();
        assert_eq!(hex::encode(signing_seed), SIGNING_SEED_HEX);

        let message = b"wave-66-message";
        let digest = crate::crypto::signed_message_digest(message);
        let enveloped_sig = pqcrypto_internals::with_seeded_rng_scope(&signing_seed, || {
            crate::crypto::sign(&enveloped_sk, &digest).unwrap()
        });
        assert!(verify_message_with_policy(
            &enveloped_pk,
            message,
            &enveloped_sig,
            false,
        ));
        assert!(verify_message_with_policy(
            &enveloped_pk,
            message,
            &enveloped_sig,
            true,
        ));

        let raw_pk = &enveloped_pk[crate::crypto::SUITE_HEADER_LEN..];
        let raw_sig = &enveloped_sig[crate::crypto::SUITE_HEADER_LEN..];
        assert_eq!(&raw_sig[..2], &[0xb1, 0x0c], "fixture must hit CR-10");
        assert!(
            !crate::crypto::verify(raw_pk, &digest, raw_sig),
            "generic autodetection must misclassify this genuine raw signature"
        );
        assert!(
            verify_message_with_policy(raw_pk, message, raw_sig, false),
            "compatible wallet policy must use the explicit raw format first"
        );
        assert!(
            !verify_message_with_policy(raw_pk, message, raw_sig, true),
            "canonical product policy must reject legacy raw records"
        );
    }
}
