// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tests for the JSON-RPC surface.
//!
//! Three layers, tested where each one actually lives:
//!
//! 1. **Formatting** — free functions over a real `CommittedState` built here,
//!    with no node, no threads and no sockets. This is where "does `getbalance`
//!    read the eUTXO set" is answered.
//! 2. **Routing and the JSON-RPC envelope** — `handle_body` against a stub
//!    backend that records what it was asked. This is where "does the wire
//!    contract hold" is answered, including every malformed-input path.
//! 3. **HTTP** — one real TCP round trip against a real listener.
//!
//! What is *not* covered is stated in the report rather than implied here: the
//! engine's own `serve_rpc` lookups (which block is at which slot, what height
//! a block has) need a running engine, and standing one up requires a
//! keystore, a genesis manifest and a mesh listener.

use super::*;
use bloch_pos_committee::attestation::{Attestation, AttestationData};
use bloch_pos_committee::header::{BlockHeaderV4, Body, VERSION_G4};
use bloch_pos_committee::state_root::{EutxoEntry, EvmCommitment};
use bloch_pos_committee::transition::GenesisValidator;

#[path = "../../build_source_digest.rs"]
mod build_source_digest_tests;

/// R242: the release-baked weak-subjectivity checkpoint must be inside the
/// source digest, or two binaries reporting one source identity could bake
/// different anchors.
#[test]
fn the_release_baked_checkpoint_is_inside_the_source_digest() {
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_nanos();
    let root = std::env::temp_dir().join(format!("a242-anchor-digest-{}-{nonce}", std::process::id()));
    let anchor = root.join(crate::ws_boot::RELEASE_ANCHOR_SOURCE);
    std::fs::create_dir_all(anchor.parent().expect("parent")).expect("dirs");
    std::fs::write(root.join("Cargo.toml"), b"[workspace]\n").expect("manifest");
    std::fs::write(root.join("Cargo.lock"), b"version = 4\n").expect("lock");
    std::fs::write(root.join("rust-toolchain.toml"), b"[toolchain]\nchannel = \"stable\"\n").expect("toolchain");
    std::fs::write(root.join("crates/lib.rs"), b"pub fn f() {}\n").expect("source");
    std::fs::write(&anchor, b"").expect("empty anchor");
    let empty = build_source_digest_tests::source_digest(&root).expect("digest");
    std::fs::write(&anchor, b"pub const RELEASE_ANCHOR_HEX: &str = \"01\";\n").expect("baked anchor");
    let baked = build_source_digest_tests::source_digest(&root).expect("digest");
    let _ = std::fs::remove_dir_all(&root);
    assert_ne!(empty.0, baked.0, "{} is outside the source digest", crate::ws_boot::RELEASE_ANCHOR_SOURCE);
}

// ─── Fixtures ───────────────────────────────────────────────────────────────

fn entry(txid: u8, vout: u32, value: u64, script: u8) -> EutxoEntry {
    EutxoEntry { txid: [txid; 32], vout, value, script_hash: [script; 32] }
}

/// A committed genesis state with two validators and four outputs across two
/// script hashes.
///
/// The values are deliberately large: the `0xAB` script hash sums to
/// 18,000,000,000,000,500 — about 2x JavaScript's 2^53 exact-integer limit —
/// so a client that reads `balance_sat` as a JSON *number* is silently wrong
/// on this fixture instead of on mainnet.
///
/// **2x and not 1,998x, since 2026-09-04.** These entries used to hold
/// 9,000,000,000,000,000,000 sat each, and the pair summed to more than THREE
/// TIMES the chain's entire genesis issuance. That was fine for the property
/// being pinned — the wire form of a big integer — and it stopped being fine
/// when `CommittedState::genesis` began refusing an opening that holds more
/// than it issued, which this fixture did by a factor of three. Exceeding
/// 2^53 is the whole requirement here and 18e15 exceeds it; being an
/// impossible supply was never part of the test and is now a caught error.
/// (`u64` was never the constraint either: `u64::MAX` is
/// 18,446,744,073,709,551,615.)
fn state_with_balances() -> CommittedState {
    let validators = vec![
        GenesisValidator {
            index: 0,
            pubkey: vec![0xAA; 64],
            staked_sat: 200_000 * 100_000_000,
            randao_commitment: [1u8; 32],
            withdrawal_credentials: vec![],
            commission_bps: 500,
        },
        GenesisValidator {
            index: 1,
            pubkey: vec![0xBB; 64],
            staked_sat: 400_000 * 100_000_000,
            randao_commitment: [2u8; 32],
            withdrawal_credentials: vec![],
            commission_bps: 1_250,
        },
    ];
    let balances = vec![
        entry(0x11, 0, 9_000_000_000_000_000, 0xAB),
        entry(0x11, 1, 9_000_000_000_000_000, 0xAB),
        entry(0x22, 0, 500, 0xAB),
        entry(0x33, 7, 12_345, 0xCD),
    ];
    CommittedState::genesis(
        BlockId::of(&genesis_header()),
        [9u8; 32],
        &validators,
        &[0],
        [0u8; 32],
        [0u8; 32],
        [0u8; 32],
        EvmCommitment {
            account_root: [0u8; 32],
            receipts_root: [0u8; 32],
            gas_used: 0,
            base_fee_per_gas: 0,
        },
        &balances,
    )
}

fn genesis_header() -> BlockHeaderV4 {
    BlockHeaderV4 {
        version: VERSION_G4,
        parent: [0u8; 32],
        state_root: [0u8; 32],
        body_root: [0u8; 32],
        slot: 0,
        proposer_index: 0,
        randao_reveal: [0u8; 32],
        randao_mix: [9u8; 32],
        justified_root: [0u8; 32],
        finalized_root: [0u8; 32],
        attestation_root: [0u8; 32],
        coherence_root: [0u8; 32],
    }
}

fn sample_block(slot: u64, txs: usize) -> BlockEnvelope {
    let header = BlockHeaderV4 {
        version: VERSION_G4,
        parent: [7u8; 32],
        state_root: [8u8; 32],
        body_root: [9u8; 32],
        slot,
        proposer_index: 3,
        randao_reveal: [0xA1; 32],
        randao_mix: [0xA2; 32],
        justified_root: [0xA3; 32],
        finalized_root: [0xA4; 32],
        attestation_root: [0xA5; 32],
        coherence_root: [0xA6; 32],
    };
    let attestations = vec![Attestation {
        validator: 1,
        data: AttestationData {
            slot,
            head: [7u8; 32],
            source_epoch: 0,
            source_root: [0u8; 32],
            target_epoch: 1,
            target_root: [7u8; 32],
        },
        signature: vec![0u8; 8],
    }];
    let transactions = (0..txs)
        .map(|i| {
            test_transfer(1, 250 + i as u64, 1_000).canonical_bytes()
        })
        .collect();
    BlockEnvelope { header, proposer_sig: vec![0u8; 4], body: Body { transactions, attestations } }
}

/// A backend that records the request and answers with a marker, so a routing
/// test can assert what the dispatcher decoded without any node behind it.
struct Spy {
    seen: Mutex<Vec<RpcRequest>>,
    answer: RpcResult,
}

impl Spy {
    fn new() -> Arc<Self> {
        Arc::new(Spy { seen: Mutex::new(Vec::new()), answer: Ok(Json::s("ok")) })
    }
    fn failing(err: RpcError) -> Arc<Self> {
        Arc::new(Spy { seen: Mutex::new(Vec::new()), answer: Err(err) })
    }
    fn last(&self) -> Option<RpcRequest> {
        self.seen.lock().unwrap().last().cloned()
    }
}

impl RpcBackend for Spy {
    fn call(&self, req: RpcRequest) -> RpcResult {
        self.seen.lock().unwrap().push(req);
        self.answer.clone()
    }
}

/// Send a body through the dispatcher and parse the response back into `Json`.
fn call(backend: &dyn RpcBackend, body: &str) -> Json {
    let text = handle_body(body, backend);
    parse_json(&text).expect("every response this module emits must be valid JSON")
}

fn request(method: &str, params: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#)
}

fn error_code(v: &Json) -> Option<i64> {
    v.get("error")?.get("code")?.as_u64().map(|u| u as i64).or_else(|| {
        match v.get("error")?.get("code")? {
            Json::Num(raw) => raw.parse().ok(),
            _ => None,
        }
    })
}

// ─── 1. Formatting, over real committed state ───────────────────────────────


/// A transfer in the shape the consensus layer now takes: real spend points
/// and real outputs, not the gas terms the variant carried before value
/// moved. These tests exercise the RPC's framing of a transaction, not its
/// validity, so the witness bytes are placeholders — nothing here submits to
/// a state transition.
fn test_transfer(inputs: u32, tx_bytes: u64, tip: u128) -> PosTransaction {
    PosTransaction::Transfer {
        inputs: (0..inputs)
            .map(|i| bloch_pos_committee::transition::TransferInput {
                txid: [i as u8; 32],
                vout: i,
                pubkey: vec![0xAB; 8],
                signature: vec![0xCD; 8],
            })
            .collect(),
        outputs: vec![bloch_pos_committee::transition::TransferOutput {
            value: 1_000,
            script_hash: [0xEE; 32],
        }],
        tx_bytes,
        tip_millisat_per_gas: tip,
    }
}

/// Epoch lockup, as shipped (armed at epoch 10,440), on a network without a
/// schedule: `getchaininfo` names the gate, and the output rows of
/// `getutxos` / `gettxout` are exactly what they were.
#[test]
fn the_epoch_lockup_is_reported_and_changes_no_output_row_the_schedule_does_not_name() {
    let st = state_with_balances();
    let head = st.head();
    let v = chain_info_json(&st, &head, st.state_root(), 0, Some(0), 12, 2, 3, 0, "devnet", (Some(0), None));
    let lockup = v.get("epoch_lockup").expect("getchaininfo.epoch_lockup");
    assert_eq!(lockup.get("activation_epoch").and_then(Json::as_u64), Some(10_440));
    assert_eq!(lockup.get("active"), Some(&Json::Bool(false)));
    assert_eq!(lockup.get("legacy"), Some(&Json::Null));
    assert_eq!(lockup.get("scripts"), Some(&Json::Arr(vec![])));

    let rows = utxos_json(&st, &[0xAB; 32], 10);
    let Some(Json::Arr(rows)) = rows.get("utxos") else { panic!("utxos") };
    assert_eq!(rows.len(), 3);
    for row in rows {
        let Json::Obj(fields) = row else { panic!("row") };
        assert_eq!(fields.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["txid", "vout", "value_sat", "script_hash"]);
    }
    let one = txout_json(&st, &[0x33; 32], 7);
    let Some(Json::Obj(fields)) = one.get("utxo") else { panic!("utxo") };
    assert_eq!(fields.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["txid", "vout", "value_sat", "script_hash"]);
}

#[test]
fn getchaininfo_reports_slot_epoch_head_root_and_both_checkpoints() {
    let st = state_with_balances();
    let head = st.head();
    // Handed in, as `Engine::head_state_root` hands it in — and pinned below
    // against `st.state_root()`, so this test still fails if the field ever
    // stops being the committed root of the state the rest of the object
    // describes.
    let v = chain_info_json(&st, &head, st.state_root(), 0, Some(0), 12, 2, 3, 0, "devnet", (Some(0), None));

    assert_eq!(v.get("slot").unwrap().as_u64(), Some(0));
    assert_eq!(v.get("epoch").unwrap().as_u64(), Some(0));
    assert_eq!(v.get("slot_in_epoch").unwrap().as_u64(), Some(0));
    assert_eq!(v.get("block_id").unwrap().as_str(), Some(crate::codec::hex32(head.as_bytes()).as_str()));
    assert_eq!(
        v.get("state_root").unwrap().as_str(),
        Some(crate::codec::hex32(&st.state_root()).as_str())
    );

    // Genesis is justified and finalized by definition — finality needs a root
    // of trust, and epoch 0's checkpoint is it.
    assert_eq!(v.get("justified").unwrap().get("epoch").unwrap().as_u64(), Some(0));
    assert_eq!(v.get("finalized").unwrap().get("epoch").unwrap().as_u64(), Some(0));
    assert_eq!(
        v.get("finalized").unwrap().get("root").unwrap().as_str(),
        Some(crate::codec::hex32(head.as_bytes()).as_str())
    );

    assert_eq!(v.get("validators").unwrap().get("total").unwrap().as_u64(), Some(2));
    assert_eq!(v.get("wall_slot").unwrap().as_u64(), Some(12));
    assert_eq!(v.get("behind_by_slots").unwrap().as_u64(), Some(12));
    assert_eq!(v.get("mempool").unwrap().as_u64(), Some(3));

    // Additive fields (2026-10-25): present, shaped, and read from params.
    let Some(Json::Arr(suites)) = v.get("signature_suites") else { panic!("signature_suites must be an array") };
    assert_eq!(suites.len(), 3);
    let s3 = &suites[2];
    assert_eq!(s3.get("suite").unwrap().as_str(), Some("0x0003"));
    assert_eq!(
        s3.get("active"),
        Some(&Json::Bool(bloch_pos_committee::params::hf3_slh_suite_active(0)))
    );
    assert_eq!(suites[1].get("spend_allowed"), Some(&Json::Bool(false)));
    let hf = v.get("hard_forks").expect("hard_forks");
    let claim = hf.get("hf1_claim_finality").expect("hf1_claim_finality");
    let e = bloch_pos_committee::params::HF1_CLAIM_FINALITY_EPOCH;
    assert_eq!(claim.get("activation_epoch"), Some(&if e == u64::MAX { Json::Null } else { Json::u(e) }));
    assert_eq!(claim.get("active"), Some(&Json::Bool(e == 0)));
}

#[test]
fn getblockbyslot_and_getblockbyid_share_one_block_shape() {
    let env = sample_block(41_290, 2);
    let v = block_json(&env, Some(41_230), Finality::Finalized, 1_790_000_000);

    assert_eq!(
        v.get("block_id").unwrap().as_str(),
        Some(crate::codec::hex32(env.block_id().as_bytes()).as_str())
    );
    assert_eq!(v.get("slot").unwrap().as_u64(), Some(41_290));
    // 41290 / 32 = 1290 — the epoch is derived, never carried in the header.
    assert_eq!(v.get("epoch").unwrap().as_u64(), Some(1_290));
    assert_eq!(v.get("height").unwrap().as_u64(), Some(41_230));
    assert_eq!(v.get("proposer_index").unwrap().as_u64(), Some(3));
    assert_eq!(v.get("tx_count").unwrap().as_u64(), Some(2));
    assert_eq!(v.get("attestation_count").unwrap().as_u64(), Some(1));
    assert_eq!(v.get("timestamp").unwrap().as_u64(), Some(1_790_000_000));

    // Every commitment in the header is exposed, so a client can verify the
    // block id itself rather than trusting this node's arithmetic.
    for field in [
        "parent",
        "state_root",
        "body_root",
        "randao_reveal",
        "randao_mix",
        "justified_root",
        "finalized_root",
        "attestation_root",
        "coherence_root",
    ] {
        assert!(
            matches!(v.get(field), Some(Json::Str(s)) if s.len() == 64),
            "{field} must be 32 bytes of hex"
        );
    }

    // A block off the canonical chain has no height, and says so with null
    // rather than with a plausible number.
    let orphan = block_json(&env, None, Finality::NotCanonical, 0);
    assert_eq!(orphan.get("height"), Some(&Json::Null));
    assert_eq!(orphan.get("finality").unwrap().as_str(), Some("not_canonical"));
}

/// The field an exchange credits a deposit on. Under PoS the guarantee is
/// Casper finalisation, not depth, so exactly one of the four states may report
/// `finalized: true`.
#[test]
fn only_a_finalized_block_reports_finalized_true() {
    let env = sample_block(100, 0);
    let cases = [
        (Finality::Finalized, "finalized", true),
        (Finality::Justified, "justified", false),
        (Finality::Canonical, "canonical", false),
        (Finality::NotCanonical, "not_canonical", false),
    ];
    for (f, label, expect_final) in cases {
        let v = block_json(&env, Some(1), f, 0);
        assert_eq!(v.get("finality").unwrap().as_str(), Some(label));
        assert_eq!(
            v.get("finalized"),
            Some(&Json::Bool(expect_final)),
            "{label}: `finalized` must be true only for a finalized block — an \
             integrator branches a deposit credit on this boolean"
        );
        assert_eq!(f.is_final(), expect_final);
    }
}

#[test]
fn getblockcount_carries_the_finalized_height_beside_the_head() {
    let v = block_count_json(41_230, 41_290, Some(41_100), 1_289, 1_288);
    assert_eq!(v.get("height").unwrap().as_u64(), Some(41_230));
    assert_eq!(v.get("slot").unwrap().as_u64(), Some(41_290));
    assert_eq!(v.get("epoch").unwrap().as_u64(), Some(1_290));
    assert_eq!(v.get("finalized_height").unwrap().as_u64(), Some(41_100));
    assert_eq!(v.get("justified_epoch").unwrap().as_u64(), Some(1_289));
    assert_eq!(v.get("finalized_epoch").unwrap().as_u64(), Some(1_288));
}

#[test]
fn getvalidator_reports_the_record_with_commission_and_lifecycle() {
    let st = state_with_balances();
    let rec = st.validator_record(1).expect("validator 1 is in the genesis registry");
    let effective =
        st.active_validators().iter().find(|v| v.index == 1).map(|v| v.effective_stake);
    let v = validator_json(&rec, effective, 0);

    assert_eq!(v.get("index").unwrap().as_u64(), Some(1));
    assert_eq!(v.get("state").unwrap().as_str(), Some("active"));
    assert_eq!(v.get("own_stake_sat").unwrap().as_str(), Some("40000000000000"));
    // R5: the rate rides on the response, because tokenomics leaves commission
    // uncapped on the bet that clients show it.
    assert_eq!(v.get("commission_bps").unwrap().as_str(), Some("1250"));
    assert_eq!(v.get("slashed"), Some(&Json::Bool(false)));
    assert_eq!(v.get("activation_epoch").unwrap().as_u64(), Some(0));
    // Never-scheduled epochs are null, not u64::MAX leaking onto the wire.
    assert_eq!(v.get("exit_epoch"), Some(&Json::Null));
    assert_eq!(v.get("withdrawable_epoch"), Some(&Json::Null));
    assert!(v.get("effective_stake_sat").unwrap().as_str().is_some());
}

#[test]
fn validator_state_orders_slashed_above_every_other_condition() {
    let st = state_with_balances();
    let base = st.validator_record(0).unwrap();

    let mut slashed_and_exiting = base.clone();
    slashed_and_exiting.slashed = true;
    slashed_and_exiting.exit_epoch = 5;
    assert_eq!(
        validator_state(&slashed_and_exiting, 0),
        "slashed",
        "a slashed validator must never be displayed as merely exiting"
    );

    let mut exiting = base.clone();
    exiting.exit_epoch = 5;
    assert_eq!(validator_state(&exiting, 0), "exiting");
    assert_eq!(validator_state(&exiting, 5), "exited");

    let mut queued = base.clone();
    queued.activation_epoch = 9;
    assert_eq!(validator_state(&queued, 0), "queued");
    assert_eq!(validator_state(&queued, 9), "active");
}

#[test]
fn getvalidator_count_matches_the_committed_registry() {
    let st = state_with_balances();
    assert_eq!(st.validator_count(), 2);
    assert_eq!(st.active_validators().len(), 2);
}

#[test]
fn getbalance_sums_the_eutxo_set_for_one_script_hash() {
    let st = state_with_balances();
    let v = balance_json(&st, &[0xAB; 32]);

    // 9e15 + 9e15 + 500. Comfortably inside u64 and held in u128; what it
    // does exceed is 2^53, so it must leave as a string.
    assert_eq!(v.get("balance_sat").unwrap().as_str(), Some("18000000000000500"));
    assert_eq!(v.get("utxo_count").unwrap().as_u64(), Some(3));

    let other = balance_json(&st, &[0xCD; 32]);
    assert_eq!(other.get("balance_sat").unwrap().as_str(), Some("12345"));

    // An address with nothing is a zero balance, not an error: an exchange
    // polling a fresh deposit address must not have to treat "no outputs yet"
    // as a failure.
    let empty = balance_json(&st, &[0xEE; 32]);
    assert_eq!(empty.get("balance_sat").unwrap().as_str(), Some("0"));
    assert_eq!(empty.get("utxo_count").unwrap().as_u64(), Some(0));
}

/// The reason `balance_sat` is `u128` and the wire form is a string. This
/// balance is 1,997x JavaScript's exact-integer limit; as a JSON number it
/// would be silently wrong in every browser that read it.
#[test]
fn amounts_are_decimal_strings_not_json_numbers() {
    let st = state_with_balances();
    let v = balance_json(&st, &[0xAB; 32]);
    let raw = v.to_string();

    assert!(
        raw.contains(r#""balance_sat":"18000000000000500""#),
        "R3: satoshi amounts must be quoted decimal strings — got {raw}"
    );
    match v.get("balance_sat") {
        Some(Json::Str(s)) => {
            assert_eq!(s.parse::<u128>().unwrap(), 18_000_000_000_000_500);
            assert!(18_000_000_000_000_500u128 > 9_007_199_254_740_991);
        }
        other => panic!("balance_sat must be a JSON string, got {other:?}"),
    }

    // The same rule holds for every satoshi field, not only the large ones —
    // "strings once they get big" is a latent bug in every client.
    let u = utxos_json(&st, &[0xCD; 32], 10);
    let first = u.get("utxos").unwrap().at(0).unwrap();
    assert!(matches!(first.get("value_sat"), Some(Json::Str(s)) if s == "12345"));
}

#[test]
fn getutxos_lists_the_outputs_and_reports_truncation() {
    let st = state_with_balances();
    let v = utxos_json(&st, &[0xAB; 32], 10);
    assert_eq!(v.get("total").unwrap().as_u64(), Some(3));
    assert_eq!(v.get("returned").unwrap().as_u64(), Some(3));
    assert_eq!(v.get("truncated"), Some(&Json::Bool(false)));

    let entries = match v.get("utxos") {
        Some(Json::Arr(a)) => a.clone(),
        other => panic!("utxos must be an array, got {other:?}"),
    };
    assert_eq!(entries.len(), 3);
    // Every returned output belongs to the requested script hash.
    for e in &entries {
        assert_eq!(e.get("script_hash").unwrap().as_str(), Some(crate::codec::hex32(&[0xAB; 32]).as_str()));
        assert!(e.get("txid").is_some() && e.get("vout").is_some());
    }

    // A short page says it was cut rather than pretending it was the whole set.
    let page = utxos_json(&st, &[0xAB; 32], 2);
    assert_eq!(page.get("total").unwrap().as_u64(), Some(3));
    assert_eq!(page.get("returned").unwrap().as_u64(), Some(2));
    assert_eq!(page.get("truncated"), Some(&Json::Bool(true)));
}

// ─── H6: the ledger reads must not be O(the ledger) ─────────────────────────

/// A committed state holding `others` outputs under one script hash and
/// `mine` under another — the shape of the founder's position in the
/// carryover, scaled down to something a test can build in milliseconds.
///
/// Values are one satoshi each so the opening cannot exceed genesis issuance,
/// which `CommittedState::genesis` refuses. The size, not the value, is what
/// this fixture is for.
fn state_with_many_outputs(others: u32, mine: u32) -> CommittedState {
    let mut balances = Vec::with_capacity((others + mine) as usize);
    for i in 0..others {
        let mut txid = [0u8; 32];
        txid[..4].copy_from_slice(&i.to_be_bytes());
        balances.push(EutxoEntry { txid, vout: 0, value: 1, script_hash: [0x77; 32] });
    }
    for i in 0..mine {
        let mut txid = [0xFFu8; 32];
        txid[..4].copy_from_slice(&i.to_be_bytes());
        balances.push(EutxoEntry { txid, vout: 0, value: 1_000, script_hash: [0xAB; 32] });
    }
    CommittedState::genesis(
        BlockId::of(&genesis_header()),
        [9u8; 32],
        &[GenesisValidator {
            index: 0,
            pubkey: vec![0xAA; 64],
            staked_sat: 200_000 * 100_000_000,
            randao_commitment: [1u8; 32],
            withdrawal_credentials: vec![],
            commission_bps: 500,
        }],
        &[0],
        [0u8; 32],
        [0u8; 32],
        [0u8; 32],
        EvmCommitment {
            account_root: [0u8; 32],
            receipts_root: [0u8; 32],
            gas_used: 0,
            base_fee_per_gas: 0,
        },
        &balances,
    )
}

/// **H6, half (a).** `getbalance` and `getutxos` must answer from the script
/// index, and `getutxos` must apply its limit *during* iteration.
///
/// The assertion is a count of entries examined, not a duration: a wall-clock
/// bound is a flake on a loaded box and says nothing about what the code did.
/// [`bloch_pos_committee::transition::eutxo_entry_visits`] counts one per
/// entry looked at, and every full walk of the set goes through the one
/// iterator that increments it — so a query that reverts to scanning is
/// counted, never silently uncounted.
///
/// What each half of the fix would look like if it regressed:
///
/// - Filtering the whole set (the pre-2026-09-05 form): ~20,008 visits here,
///   452,726 on mainnet, on the thread that proposes blocks.
/// - Indexing but collecting the holder's outputs before applying the limit
///   (the half-fix): the `limit: 1` case below visits all 8 instead of 1, and
///   at the founder's size that is hundreds of thousands of visits to return
///   one output.
#[test]
fn ledger_reads_use_the_script_index_and_stop_at_the_page() {
    use bloch_pos_committee::transition::{eutxo_entry_visits, reset_eutxo_entry_visits};

    // 2,000 rather than the carryover's 452,726: the assertion is a RATIO
    // (16 visits against 2,008), and a debug-build genesis pays a full
    // Merkle build plus the `EutxoSet` debug invariants per entry, which at
    // mainnet size turns this test into a minute of wall clock for a fact
    // 2,000 entries already settle.
    const OTHERS: u32 = 2_000;
    const MINE: u32 = 8;
    let st = state_with_many_outputs(OTHERS, MINE);

    // Balance: the count comes from the index without visiting anything, the
    // sum visits only the holder's own outputs.
    reset_eutxo_entry_visits();
    let v = balance_json(&st, &[0xAB; 32]);
    let visited = eutxo_entry_visits();
    assert_eq!(v.get("utxo_count").unwrap().as_u64(), Some(u64::from(MINE)));
    assert_eq!(v.get("balance_sat").unwrap().as_str(), Some("8000"));
    assert!(
        visited <= u64::from(MINE) * 2,
        "getbalance visited {visited} of {} outputs to sum {MINE}: it is walking the \
         set, not the index",
        OTHERS + MINE
    );

    // A holder with nothing must not walk the set either — the fresh-deposit
    // address an exchange polls in a loop.
    reset_eutxo_entry_visits();
    let empty = balance_json(&st, &[0xEE; 32]);
    assert_eq!(empty.get("balance_sat").unwrap().as_str(), Some("0"));
    assert_eq!(eutxo_entry_visits(), 0, "an empty balance must visit no output at all");

    // The page: `total` is free, and asking for one output visits one output.
    reset_eutxo_entry_visits();
    let page = utxos_json(&st, &[0xAB; 32], 1);
    let visited = eutxo_entry_visits();
    assert_eq!(page.get("total").unwrap().as_u64(), Some(u64::from(MINE)));
    assert_eq!(page.get("returned").unwrap().as_u64(), Some(1));
    assert_eq!(page.get("truncated"), Some(&Json::Bool(true)));
    assert!(
        visited <= 2,
        "getutxos with limit 1 visited {visited} outputs: the limit is being applied \
         after a full collect, not during iteration"
    );

    // The index is not merely fast, it is RIGHT: the same answer a scan gives.
    //
    // This scan is also the counter's oracle. Without it the assertions above
    // could pass because the meter is broken rather than because the query is
    // cheap — so the scan is measured too, and it must cost what a scan
    // costs. That is what makes this a mutation test rather than a
    // measurement of nothing: restore either query to its filtering form and
    // its visit count moves to THIS number, and the bounds above fail.
    reset_eutxo_entry_visits();
    let scanned: u128 = st
        .eutxos()
        .filter(|e| e.script_hash == [0xAB; 32])
        .map(|e| u128::from(e.value))
        .sum();
    let scan_cost = eutxo_entry_visits();
    assert_eq!(scanned, 8_000);
    assert!(
        scan_cost >= u64::from(OTHERS),
        "the visit counter is not counting a full walk ({scan_cost} for {} entries):          every bound in this test would pass vacuously",
        OTHERS + MINE
    );
    assert_eq!(st.utxo_count_for_script(&[0x77; 32]), OTHERS as usize);
}

/// **H6, half (b).** State-only reads are answered off the published head, so
/// a large query cannot occupy the consensus thread.
///
/// Proved by taking the consensus thread away: the receiver is dropped, so
/// anything that goes through the channel fails. `getbalance` still answers,
/// which it could only do from the snapshot; `getchaininfo` — which reads the
/// chain store and legitimately belongs on the loop — still fails, so the test
/// is pinning a *split*, not a backend that answers everything locally.
#[test]
fn state_only_reads_are_served_off_the_published_head() {
    use sha3::{Digest, Sha3_256};
    use std::sync::Mutex as StdMutex;

    let st = Arc::new(state_with_balances());
    let head: crate::engine::SharedHead = Arc::new(StdMutex::new(Arc::clone(&st)));

    let (tx, rx) = std::sync::mpsc::channel();
    drop(rx); // there is no consensus thread; every send from here on fails.

    // Ledger replies carry the finality line, which the connection thread
    // reads from the published `getblockcount` summary, so this backend
    // publishes one (RPC-6).
    let published: SharedBlockCount =
        Arc::new(StdMutex::new(block_count_json(17, 23, Some(11), 2, 1)));
    let backend = EngineBackend::with_published(tx, head, published);

    let v = backend
        .call(RpcRequest::Balance([0xAB; 32]))
        .expect("getbalance must be answerable with no consensus thread listening");
    assert_eq!(v.get("balance_sat").unwrap().as_str(), Some("18000000000000500"));

    let u = backend
        .call(RpcRequest::Utxos { script_hash: [0xAB; 32], limit: 2 })
        .expect("getutxos must be answerable with no consensus thread listening");
    assert_eq!(u.get("total").unwrap().as_u64(), Some(3));
    assert_eq!(u.get("returned").unwrap().as_u64(), Some(2));

    let validator = backend
        .call(RpcRequest::Validator(0))
        .expect("getvalidator must not need the consensus thread");
    assert_eq!(validator.get("index").unwrap().as_u64(), Some(0));

    let count = backend
        .call(RpcRequest::ValidatorCount)
        .expect("getvalidatorcount must not need the consensus thread");
    assert_eq!(count.get("total").unwrap().as_u64(), Some(2));

    let key_hash: [u8; 32] = Sha3_256::digest(&st.validator_record(1).unwrap().pubkey).into();
    let by_key = backend
        .call(RpcRequest::ValidatorByKey(key_hash))
        .expect("getvalidatorbykey must not need the consensus thread");
    assert_eq!(by_key.get("index").unwrap().as_u64(), Some(1));

    let validators = backend
        .call(RpcRequest::Validators)
        .expect("getvalidators must not need the consensus thread");
    let Json::Arr(entries) = validators else { panic!("getvalidators must return an array") };
    assert_eq!(entries.len(), 2);

    let missing = backend.call(RpcRequest::Validator(u32::MAX)).unwrap_err();
    assert_eq!(missing.code, VALIDATOR_NOT_FOUND);

    assert!(
        backend.call(RpcRequest::ChainInfo).is_err(),
        "a read that needs the chain store must still go to the loop — a backend that \
         answers everything from a state snapshot would be answering questions the \
         snapshot cannot see"
    );
}

/// A backend with no head handle is what it always was: everything crosses the
/// channel. The fallback exists, and this is what keeps the test above from
/// passing for the wrong reason.
#[test]
fn a_backend_without_a_head_still_routes_balance_to_the_loop() {
    let (tx, rx) = std::sync::mpsc::channel();
    drop(rx);
    let backend = EngineBackend::new(tx);
    assert!(backend.call(RpcRequest::Balance([0xAB; 32])).is_err());
}

#[test]
fn rpc_connection_admission_releases_per_ip_and_global_slots_together() {
    let live = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let limits = Arc::new(crate::connection_limit::Limits::default());
    let crowded: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let mapped: std::net::IpAddr = "::ffff:192.0.2.1".parse().unwrap();
    let mut held = Vec::new();

    for _ in 0..MAX_CONNECTIONS_PER_IP {
        held.push(reserve_connection(crowded, &live, &limits).expect("source has room"));
    }
    assert!(
        reserve_connection(mapped, &live, &limits).is_none(),
        "IPv4-mapped IPv6 must share the source cap",
    );
    assert!(
        reserve_connection("192.0.2.2".parse().unwrap(), &live, &limits).is_some(),
        "one source must not consume the global allowance",
    );
    drop(held.pop());
    assert!(
        reserve_connection(crowded, &live, &limits).is_some(),
        "dropping the combined guard restores both charges",
    );
    drop(held);
    assert_eq!(live.load(std::sync::atomic::Ordering::SeqCst), 0);

    let live = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let limits = Arc::new(crate::connection_limit::Limits::default());
    let mut all = Vec::new();
    for octet in 1..=MAX_CONNECTIONS {
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, octet as u8));
        all.push(reserve_connection(ip, &live, &limits).expect("global budget has room"));
    }
    assert!(
        reserve_connection("203.0.113.1".parse().unwrap(), &live, &limits).is_none(),
        "distinct sources must still obey the global worker cap",
    );
    drop(all);
    assert_eq!(live.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(reserve_connection("203.0.113.1".parse().unwrap(), &live, &limits).is_some());
}

/// Process identity is compiled into the RPC module. It must remain available
/// without a published head or a listening consensus thread, while a genuine
/// engine read still fails in that setup. This pins both sides of the split.
#[test]
fn build_info_is_answered_before_the_engine_queue() {
    let (tx, rx) = std::sync::mpsc::channel();
    drop(rx);
    let backend = EngineBackend::new(tx);

    let info = backend
        .call(RpcRequest::BuildInfo)
        .expect("compiled build identity must not need the consensus thread");
    assert_eq!(info, build_info_json(), "local dispatch must use the canonical formatter");

    assert!(
        backend.call(RpcRequest::ChainInfo).is_err(),
        "chain-owned reads must still cross the unavailable engine queue"
    );
}

/// **RPC-6.** `getbalance`, `getutxos` and `gettxout` answer from the
/// unfinalized head. Each reply must say which slot it was read at and where
/// the node's finality line is, in `getblockcount`'s names and representation,
/// without renaming or dropping a field that was already there.
#[test]
fn ledger_reads_report_the_read_slot_and_the_finality_line() {
    let st = state_with_balances();
    let line = FinalityLine { finalized_height: Some(11), finalized_epoch: 1 };

    let bare = balance_json(&st, &[0xAB; 32]);
    let v = with_read_point(bare.clone(), &st, line);
    assert_eq!(v.get("at_slot").unwrap().as_u64(), Some(st.slot()));
    assert_eq!(v.get("finalized_height").unwrap().as_u64(), Some(11));
    assert_eq!(v.get("finalized_epoch").unwrap().as_u64(), Some(1));
    // Additive: every field of the old reply is still there, unchanged and in
    // the same order, ahead of the new ones.
    let (Json::Obj(before), Json::Obj(after)) = (&bare, &v) else { panic!("objects") };
    assert_eq!(&after[..before.len()], &before[..]);
    assert_eq!(after.len(), before.len() + 3);

    let bare = utxos_json(&st, &[0xAB; 32], 2);
    let u = with_read_point(bare.clone(), &st, line);
    assert_eq!(u.get("at_slot").unwrap().as_u64(), Some(st.slot()));
    assert_eq!(u.get("finalized_height").unwrap().as_u64(), Some(11));
    assert_eq!(u.get("finalized_epoch").unwrap().as_u64(), Some(1));
    let (Json::Obj(before), Json::Obj(after)) = (&bare, &u) else { panic!("objects") };
    assert_eq!(&after[..before.len()], &before[..]);

    // `gettxout` already had `at_slot`: it is kept, not repeated — for an
    // output that exists and for one that does not.
    let existing = st.eutxos().next().expect("the fixture has outputs");
    for bare in [
        txout_json(&st, &existing.txid, existing.vout),
        txout_json(&st, &[0x5A; 32], 9),
    ] {
        let t = with_read_point(bare.clone(), &st, line);
        let (Json::Obj(before), Json::Obj(after)) = (&bare, &t) else { panic!("objects") };
        assert_eq!(&after[..before.len()], &before[..]);
        assert_eq!(after.iter().filter(|(k, _)| k == "at_slot").count(), 1);
        assert_eq!(t.get("at_slot").unwrap().as_u64(), Some(st.slot()));
        assert_eq!(t.get("finalized_height").unwrap().as_u64(), Some(11));
        assert_eq!(t.get("finalized_epoch").unwrap().as_u64(), Some(1));
    }

    // A checkpoint the node cannot place on its chain is `null`, exactly as
    // on `getblockcount` — present, not omitted, and not a zero.
    let unplaced = FinalityLine { finalized_height: None, finalized_epoch: 4 };
    let v = with_read_point(balance_json(&st, &[0xAB; 32]), &st, unplaced);
    assert_eq!(v.get("finalized_height"), Some(&Json::Null));
    assert_eq!(v.get("finalized_epoch").unwrap().as_u64(), Some(4));
}

/// The published-head path takes the finality line whole from the published
/// `getblockcount` generation, and never invents one: with no summary, or one
/// it cannot read, the ledger read goes to the loop (here: fails, because
/// nothing is listening) while other state-only reads still answer.
#[test]
fn published_ledger_reads_take_the_finality_line_from_the_published_summary() {
    use std::sync::Mutex as StdMutex;

    let st = Arc::new(state_with_balances());
    let existing = st.eutxos().next().expect("the fixture has outputs");
    let (txid, vout) = (existing.txid, existing.vout);
    let requests = || {
        [
            RpcRequest::Balance([0xAB; 32]),
            RpcRequest::Utxos { script_hash: [0xAB; 32], limit: 2 },
            RpcRequest::TxOut { txid, vout },
        ]
    };
    let backend_with = |summary: Option<Json>| {
        let head: crate::engine::SharedHead = Arc::new(StdMutex::new(Arc::clone(&st)));
        let (tx, rx) = std::sync::mpsc::channel();
        drop(rx);
        match summary {
            Some(json) => EngineBackend::with_published(tx, head, Arc::new(StdMutex::new(json))),
            None => EngineBackend::with_head(tx, head),
        }
    };

    for (finalized_height, expected) in [(Some(11), Json::u(11)), (None, Json::Null)] {
        let backend = backend_with(Some(block_count_json(17, 23, finalized_height, 2, 1)));
        for req in requests() {
            let v = backend.call(req).expect("answered with no consensus thread listening");
            assert_eq!(v.get("at_slot").unwrap().as_u64(), Some(st.slot()));
            assert_eq!(v.get("finalized_height"), Some(&expected));
            assert_eq!(v.get("finalized_epoch").unwrap().as_u64(), Some(1));
        }
    }

    for summary in [None, Some(Json::obj(vec![("height", Json::u(17))])), Some(Json::Null)] {
        let backend = backend_with(summary);
        for req in requests() {
            assert!(
                backend.call(req).is_err(),
                "a ledger read with no readable finality line must cross to the loop,                  not answer without one"
            );
        }
        assert!(backend.call(RpcRequest::ValidatorCount).is_ok());
    }
}

/// The block-count polling response is one complete published generation and
/// does not consume engine queue capacity. A chain-owned query without such a
/// publication still proves the dropped receiver is genuinely unavailable.
#[test]
fn block_count_is_answered_from_the_published_canonical_summary() {
    use std::sync::Mutex as StdMutex;

    let state = Arc::new(state_with_balances());
    let head: crate::engine::SharedHead = Arc::new(StdMutex::new(state));
    let expected = block_count_json(17, 23, Some(11), 2, 1);
    let published: SharedBlockCount = Arc::new(StdMutex::new(expected.clone()));
    let (tx, rx) = std::sync::mpsc::channel();
    drop(rx);

    let backend = EngineBackend::with_published(tx, head, published);
    assert_eq!(
        backend.call(RpcRequest::BlockCount),
        Ok(expected),
        "published block count must not need a listening consensus thread"
    );
    assert!(
        backend.call(RpcRequest::ChainInfo).is_err(),
        "other chain-owned reads must still cross the unavailable queue"
    );
}

#[test]
fn getmempoolinfo_reports_size_capacity_and_the_next_price() {
    let v = mempool_info_json(7, 4_096, 1_750, 1_000, 12, 34, 9, 3);
    assert_eq!(v.get("size").unwrap().as_u64(), Some(7));
    assert_eq!(v.get("max").unwrap().as_u64(), Some(4_096));
    assert_eq!(v.get("bytes").unwrap().as_u64(), Some(1_750));
    assert_eq!(v.get("next_base_fee_millisat_per_gas").unwrap().as_str(), Some("1000"));
    // O cache de recusa, de fora (2026-08-30). Duas perguntas diferentes:
    // quantas transacoes o no se recusa a readmitir, e quantas reofertas ele
    // ja recusou de fato. Cache com entradas e zero hits nao esta barrando
    // nada real.
    assert_eq!(v.get("barred").unwrap().as_u64(), Some(12));
    assert_eq!(v.get("barred_hits").unwrap().as_u64(), Some(34));
    // Dropped for AGE, which is none of the above: a pool that shrank because
    // blocks took things and one the TTL swept clean look identical without
    // this counter, and only the second is a defect an operator must see.
    assert_eq!(v.get("expired").unwrap().as_u64(), Some(9));
    // R7 M6: evictions for a higher-fee arrival at capacity, distinct from
    // age-based expiry above.
    assert_eq!(v.get("evicted_low_fee").unwrap().as_u64(), Some(3));
}

#[test]
fn sendrawtransaction_reply_names_the_kind_and_disclaims_the_hash() {
    let tx = test_transfer(2, 400, 5);
    let v = submitted_json(&tx, Admitted::New);
    assert_eq!(v.get("accepted"), Some(&Json::Bool(true)));
    assert_eq!(v.get("status").unwrap().as_str(), Some("accepted"));
    assert_eq!(v.get("kind").unwrap().as_str(), Some("transfer"));
    assert_eq!(v.get("bytes").unwrap().as_u64(), Some(tx.canonical_bytes().len() as u64));
    assert!(matches!(v.get("tx_hash"), Some(Json::Str(s)) if s.len() == 64));
    // The handle must not be mistaken for a consensus txid — there is none.
    assert!(v.get("tx_hash_note").unwrap().as_str().unwrap().contains("not a consensus"));

    let dup = submitted_json(&tx, Admitted::Duplicate);
    assert_eq!(dup.get("status").unwrap().as_str(), Some("duplicate"));
    assert_eq!(dup.get("accepted"), Some(&Json::Bool(true)));
}

#[test]
fn prepared_submission_reuses_large_canonical_owner_with_exact_reply_parity() {
    let tx = test_transfer(8_192, 500_000, 7);
    let oracle = tx.canonical_bytes();
    assert!(
        oracle.len() > 400 * 1024,
        "fixture must make a proportional copy material"
    );
    assert!(
        oracle.len().saturating_mul(2) < MAX_BODY_BYTES,
        "fixture's hex form must remain inside the real RPC body cap"
    );

    let prepared = PreparedSubmission::new(&tx, &oracle);
    assert_eq!(
        prepared.into_json(Admitted::New),
        submitted_json(&tx, Admitted::New),
        "the reused canonical owner must not change any RPC receipt field",
    );
}

// ─── 2. Routing and the JSON-RPC envelope ───────────────────────────────────

#[test]
fn every_method_routes_to_its_request() {
    let spy = Spy::new();
    let b = spy.as_ref();
    let script = "ab".repeat(32);

    call(b, &request("getchaininfo", "[]"));
    assert_eq!(spy.last(), Some(RpcRequest::ChainInfo));

    call(b, &request("getblockcount", "[]"));
    assert_eq!(spy.last(), Some(RpcRequest::BlockCount));

    call(b, &request("getblockbyslot", "[41290]"));
    assert_eq!(spy.last(), Some(RpcRequest::BlockBySlot(41_290)));

    call(b, &request("getblockbyid", &format!("[\"{}\"]", "cd".repeat(32))));
    assert_eq!(spy.last(), Some(RpcRequest::BlockById([0xCD; 32])));

    call(b, &request("getvalidator", "[7]"));
    assert_eq!(spy.last(), Some(RpcRequest::Validator(7)));

    call(b, &request("getvalidatorcount", "[]"));
    assert_eq!(spy.last(), Some(RpcRequest::ValidatorCount));

    call(b, &request("getbalance", &format!("[\"{script}\"]")));
    assert_eq!(spy.last(), Some(RpcRequest::Balance([0xAB; 32])));

    call(b, &request("getutxos", &format!("[\"{script}\"]")));
    assert_eq!(
        spy.last(),
        Some(RpcRequest::Utxos { script_hash: [0xAB; 32], limit: UTXO_PAGE_DEFAULT })
    );

    call(b, &request("getmempoolinfo", "[]"));
    assert_eq!(spy.last(), Some(RpcRequest::MempoolInfo));

    let tx = test_transfer(1, 250, 1_000);
    let hex: String = tx.canonical_bytes().iter().map(|b| format!("{b:02x}")).collect();
    call(b, &request("sendrawtransaction", &format!("[\"{hex}\"]")));
    assert_eq!(spy.last(), Some(RpcRequest::SendRawTransaction(tx)));
}

/// `gettxout` routes one outpoint, and refuses what it cannot answer.
///
/// The refusals matter more than the happy path here. This method exists so a
/// go/no-go check before the vesting-lock flag day can be a query instead of an
/// assumption, and a check that silently accepts a malformed outpoint is worse
/// than no check: it would answer about an output nobody asked about.
#[test]
fn gettxout_routes_an_outpoint_and_refuses_a_malformed_one() {
    let spy = Spy::new();
    let b = spy.as_ref();
    let txid = "cd".repeat(32);

    // Control: a well-formed call must reach the backend as the outpoint asked
    // for. Without this half, the refusals below would pass against a method
    // that refuses everything.
    call(b, &request("gettxout", &format!("[\"{txid}\", 3]")));
    assert_eq!(spy.last(), Some(RpcRequest::TxOut { txid: [0xCD; 32], vout: 3 }));

    // vout defaults to 0 rather than erroring: an outpoint's index is almost
    // always zero for the allocation outputs this was written for, and a
    // required argument that is nearly always the same value invites being
    // typed wrong.
    call(b, &request("gettxout", &format!("[\"{txid}\"]")));
    assert_eq!(spy.last(), Some(RpcRequest::TxOut { txid: [0xCD; 32], vout: 0 }));

    let before = spy.last();
    call(b, &request("gettxout", "[]"));
    assert_eq!(spy.last(), before, "a missing txid must not reach the backend");
    call(b, &request("gettxout", "[\"ab\"]"));
    assert_eq!(spy.last(), before, "a short txid must not reach the backend");
    call(b, &request("gettxout", &format!("[\"{txid}\", -1]")));
    assert_eq!(spy.last(), before, "a negative vout must not reach the backend");
    call(b, &request("gettxout", &format!("[\"{txid}\", 4294967296]")));
    assert_eq!(spy.last(), before, "a vout past 32 bits must not reach the backend");
}

/// `listunspent` is the exchange-facing name for `getutxos`. Two names, one
/// request — a second semantics for the second name is how a client ends up
/// with two balances that disagree.
#[test]
fn listunspent_is_the_same_request_as_getutxos() {
    let spy = Spy::new();
    let script = "ab".repeat(32);
    call(spy.as_ref(), &request("getutxos", &format!("[\"{script}\", 5]")));
    let a = spy.last();
    call(spy.as_ref(), &request("listunspent", &format!("[\"{script}\", 5]")));
    assert_eq!(a, spy.last());
    assert_eq!(a, Some(RpcRequest::Utxos { script_hash: [0xAB; 32], limit: 5 }));
}

#[test]
fn named_params_work_as_well_as_positional() {
    let spy = Spy::new();
    call(spy.as_ref(), &request("getblockbyslot", r#"{"slot":99}"#));
    assert_eq!(spy.last(), Some(RpcRequest::BlockBySlot(99)));

    call(spy.as_ref(), &request("getvalidator", r#"{"index":4}"#));
    assert_eq!(spy.last(), Some(RpcRequest::Validator(4)));
}

#[test]
fn getutxos_limit_is_clamped_rather_than_trusted() {
    let spy = Spy::new();
    let script = "ab".repeat(32);
    call(spy.as_ref(), &request("getutxos", &format!("[\"{script}\", 99999999]")));
    assert_eq!(
        spy.last(),
        Some(RpcRequest::Utxos { script_hash: [0xAB; 32], limit: UTXO_PAGE_MAX }),
        "an unbounded page size is a memory amplification on an unauthenticated port"
    );
}

/// `gettransaction` and `getnewaddress` are the two methods the integration
/// asked for that this build cannot honestly serve. Each answers with its own
/// code and an explanation, rather than with an approximation or a bare
/// "method not found" that would send someone hunting for a newer binary.
#[test]
fn unsupported_capabilities_refuse_with_their_own_codes_and_reasons() {
    let spy = Spy::new();

    let v = call(spy.as_ref(), &request("gettransaction", r#"["ab"]"#));
    assert_eq!(error_code(&v), Some(NO_TRANSACTION_INDEX));
    let msg = v.get("error").unwrap().get("message").unwrap().as_str().unwrap();
    assert!(
        msg.contains("no transaction index"),
        "the message must say why, not just no: {msg}"
    );
    assert!(msg.contains("do not retry"), "a permanent answer must say it is permanent");
    assert!(spy.last().is_none(), "a refused method must never reach the node");

    let v = call(spy.as_ref(), &request("getnewaddress", "[]"));
    assert_eq!(error_code(&v), Some(NO_WALLET));
    let msg = v.get("error").unwrap().get("message").unwrap().as_str().unwrap();
    assert!(
        msg.contains("never mint key material"),
        "the refusal must name the key-generation rule: {msg}"
    );
    assert!(spy.last().is_none(), "a node RPC must not generate keys, ever");
}

/// Bytes that are not a canonical transaction are refused **before** the node
/// sees them, with a code distinct from a hex-encoding mistake.
#[test]
fn sendrawtransaction_rejects_bytes_that_do_not_decode() {
    let spy = Spy::new();

    // Unknown discriminant.
    let v = call(spy.as_ref(), &request("sendrawtransaction", r#"["ff00"]"#));
    assert_eq!(error_code(&v), Some(TX_DECODE_FAILED));
    assert!(spy.last().is_none(), "undecodable bytes must never reach the mempool");

    // Truncated mid-field: the tag is a valid Transfer, the fields are missing.
    let v = call(spy.as_ref(), &request("sendrawtransaction", r#"["0101"]"#));
    assert_eq!(error_code(&v), Some(TX_DECODE_FAILED));
    assert!(spy.last().is_none());

    // Trailing bytes past a complete transaction. Injectivity is what makes
    // `body_root` meaningful, so two encodings of one transaction must not both
    // be accepted.
    let mut trailing = PosTransaction::Exit { validator: 3 }.canonical_bytes();
    trailing.push(0);
    let hex: String = trailing.iter().map(|b| format!("{b:02x}")).collect();
    let v = call(spy.as_ref(), &request("sendrawtransaction", &format!("[\"{hex}\"]")));
    assert_eq!(error_code(&v), Some(TX_DECODE_FAILED));
    assert!(spy.last().is_none());

    // Slashing evidence is one-way by construction — it folds its nested
    // messages in through signing roots, which nothing recovers an envelope
    // from. It must be refused here rather than half-accepted.
    let v = call(spy.as_ref(), &request("sendrawtransaction", r#"["05"]"#));
    assert_eq!(error_code(&v), Some(TX_DECODE_FAILED));
    assert!(spy.last().is_none());

    // Bad hex is a DIFFERENT cause and gets a different code: the client made
    // an encoding mistake rather than submitting a malformed transaction.
    let v = call(spy.as_ref(), &request("sendrawtransaction", r#"["zz"]"#));
    assert_eq!(error_code(&v), Some(-32602));
    let v = call(spy.as_ref(), &request("sendrawtransaction", r#"["010"]"#));
    assert_eq!(error_code(&v), Some(-32602), "odd-length hex is not a partial decode");
    assert!(spy.last().is_none());

    // And a transaction that DOES decode reaches the node, so the tests above
    // are not passing because everything is refused.
    let good = PosTransaction::Exit { validator: 3 };
    let hex: String = good.canonical_bytes().iter().map(|b| format!("{b:02x}")).collect();
    call(spy.as_ref(), &request("sendrawtransaction", &format!("[\"{hex}\"]")));
    assert_eq!(spy.last(), Some(RpcRequest::SendRawTransaction(good)));
}

/// The property that matters most on an unauthenticated port: no input, however
/// malformed, can panic the process. A panic here is a validator that anyone
/// can stop with one HTTP request.
#[test]
fn malformed_input_never_panics_and_always_answers_json_rpc() {
    let spy = Spy::new();
    let b = spy.as_ref();

    let cases: Vec<(&str, i64)> = vec![
        // Not JSON at all.
        ("", -32700),
        ("{", -32700),
        ("not json", -32700),
        ("{\"method\":}", -32700),
        (r#"{"method":"getchaininfo",}"#, -32700),
        (r#"{"a":1}{"b":2}"#, -32700),
        ("\"unterminated", -32700),
        (r#"{"a":01}"#, -32700),
        (r#"{"a":1e}"#, -32700),
        // JSON, but not a JSON-RPC request.
        ("null", -32600),
        ("42", -32600),
        (r#""a string""#, -32600),
        ("[]", -32600),
        (r#"[{"method":"getchaininfo"}]"#, -32600),
        ("{}", -32600),
        (r#"{"method":42}"#, -32600),
        (r#"{"jsonrpc":"1.0","method":"getchaininfo"}"#, -32600),
        // Real method, wrong arguments.
        (r#"{"method":"getblockbyslot"}"#, -32602),
        (r#"{"method":"getblockbyslot","params":[]}"#, -32602),
        (r#"{"method":"getblockbyslot","params":["abc"]}"#, -32602),
        (r#"{"method":"getblockbyslot","params":[-1]}"#, -32602),
        (r#"{"method":"getblockbyslot","params":[1.5]}"#, -32602),
        (r#"{"method":"getblockbyid","params":["xyz"]}"#, -32602),
        (r#"{"method":"getblockbyid","params":["aabb"]}"#, -32602),
        (r#"{"method":"getblockbyid","params":[123]}"#, -32602),
        (r#"{"method":"getbalance","params":[null]}"#, -32602),
        (r#"{"method":"getvalidator","params":[4294967296]}"#, -32602),
        (r#"{"method":"sendrawtransaction","params":[""]}"#, -32602),
        // No such method.
        (r#"{"method":"getblocktemplate"}"#, -32601),
        (r#"{"method":"submitblock","params":[1]}"#, -32601),
        (r#"{"method":""}"#, -32601),
    ];

    for (body, expected) in cases {
        let v = call(b, body);
        assert_eq!(
            error_code(&v),
            Some(expected),
            "body {body:?} should have produced error {expected}, got {}",
            v.to_string()
        );
        assert_eq!(v.get("jsonrpc").unwrap().as_str(), Some("2.0"));
        assert!(v.get("result").is_none(), "R4: a failure must not carry a result");
        assert!(
            !v.get("error").unwrap().get("message").unwrap().as_str().unwrap().is_empty(),
            "every error must explain itself"
        );
    }
}

/// A hostile body must not be able to exhaust the stack. Without a depth limit
/// the recursive parser aborts the process, which on a validator is a remote
/// kill switch.
#[test]
fn deeply_nested_json_is_refused_not_fatal() {
    let spy = Spy::new();
    let body = format!("{}{}", "[".repeat(50_000), "]".repeat(50_000));
    let v = call(spy.as_ref(), &body);
    assert_eq!(error_code(&v), Some(-32700));

    // Just inside the limit still parses, so the bound is a real boundary and
    // not an accidental rejection of everything nested.
    let ok = format!("{}{}", "[".repeat(60), "]".repeat(60));
    assert!(parse_json(&ok).is_ok());
}

#[test]
fn the_request_id_comes_back_unchanged_including_on_errors() {
    let spy = Spy::new();
    let b = spy.as_ref();

    let v = call(b, r#"{"jsonrpc":"2.0","id":7,"method":"getchaininfo"}"#);
    assert_eq!(v.get("id"), Some(&Json::Num("7".into())));

    let v = call(b, r#"{"jsonrpc":"2.0","id":"abc-123","method":"nosuch"}"#);
    assert_eq!(v.get("id").unwrap().as_str(), Some("abc-123"));

    // An id past 2^53 must survive: it is a client's correlation key, and a
    // parser that routed it through a double would hand back a different one.
    let v = call(b, r#"{"jsonrpc":"2.0","id":9007199254740993,"method":"getchaininfo"}"#);
    assert_eq!(v.get("id"), Some(&Json::Num("9007199254740993".into())));

    // Absent id is echoed as null rather than invented.
    let v = call(b, r#"{"jsonrpc":"2.0","method":"getchaininfo"}"#);
    assert_eq!(v.get("id"), Some(&Json::Null));
}

#[test]
fn a_backend_failure_becomes_a_top_level_error_object() {
    let spy = Spy::failing(RpcError::new(BLOCK_NOT_FOUND, "no block 0xdead is known"));
    let v = call(spy.as_ref(), &request("getblockbyslot", "[5]"));
    assert_eq!(error_code(&v), Some(BLOCK_NOT_FOUND));
    assert_eq!(
        v.get("error").unwrap().get("message").unwrap().as_str(),
        Some("no block 0xdead is known")
    );
    // R4 again, at the seam where V3 got it wrong: never a string under
    // `result` with a 200.
    assert!(v.get("result").is_none());
}

#[test]
fn a_successful_call_carries_result_and_no_error() {
    let spy = Spy::new();
    let v = call(spy.as_ref(), &request("getchaininfo", "[]"));
    assert_eq!(v.get("result").unwrap().as_str(), Some("ok"));
    assert!(v.get("error").is_none());
    assert_eq!(v.get("jsonrpc").unwrap().as_str(), Some("2.0"));
}

#[test]
fn an_unreachable_engine_is_reported_not_hung() {
    // A backend whose engine channel is already closed: this is what every
    // in-flight request sees when the node stops.
    let (tx, rx) = mpsc::channel::<crate::engine::EngineEvent>();
    drop(rx);
    let backend = EngineBackend::new(tx);
    let err = backend.call(RpcRequest::ChainInfo).expect_err("a dead engine must not look healthy");
    assert_eq!(err.code, NODE_UNAVAILABLE);
    assert!(err.message.contains("shutting down"));
}

// ─── 3. JSON round-trips ────────────────────────────────────────────────────

#[test]
fn json_strings_round_trip_through_escaping() {
    for original in [
        "plain",
        "with \"quotes\"",
        "back\\slash",
        "new\nline\ttab\r",
        "control\u{0001}char",
        "unicode: ação, 日本語, \u{1F600}",
        "",
    ] {
        let encoded = Json::s(original).to_string();
        let decoded = parse_json(&encoded).expect("our own output must parse");
        assert_eq!(decoded.as_str(), Some(original), "round trip failed for {original:?}");
    }
}

#[test]
fn json_escape_sequences_decode() {
    let v = parse_json(r#"{"k":"aAb\n\\\"é😀"}"#).unwrap();
    assert_eq!(v.get("k").unwrap().as_str(), Some("aAb\n\\\"é😀"));

    // A lone surrogate is not a character; substituting is the non-panicking
    // answer, and the parse still succeeds.
    let v = parse_json(r#"{"k":"\ud800"}"#).unwrap();
    assert_eq!(v.get("k").unwrap().as_str(), Some("\u{FFFD}"));
}

#[test]
fn json_numbers_keep_their_exact_text() {
    let v = parse_json(r#"[0,-1,1.5,1e10,9007199254740993,18000000000000000500]"#).unwrap();
    assert_eq!(v.at(4).unwrap().as_u64(), Some(9_007_199_254_740_993));
    // Beyond u64 the token is preserved even though it does not fit — the
    // parser's job is fidelity, not coercion.
    assert_eq!(v.at(5), Some(&Json::Num("18000000000000000500".into())));
    // Non-integers are refused by `as_u64` rather than truncated to 1.
    assert_eq!(v.at(2).unwrap().as_u64(), None);
    assert_eq!(v.at(1).unwrap().as_u64(), None);
}

#[test]
fn hex_decoding_refuses_malformed_input() {
    assert_eq!(from_hex("00ff"), Some(vec![0x00, 0xff]));
    assert_eq!(from_hex("0x00ff"), Some(vec![0x00, 0xff]));
    assert_eq!(from_hex(""), Some(vec![]));
    assert_eq!(from_hex("f"), None, "odd length");
    assert_eq!(from_hex("zz"), None, "not hex");
    assert_eq!(from_hex("00 ff"), None, "embedded space");
    // Multi-byte characters must not panic a byte-pair walk.
    assert_eq!(from_hex("ação"), None);
}

// ─── 4. HTTP, over a real socket ────────────────────────────────────────────

/// Send a raw HTTP request to `addr` and return the full response text.
fn http(addr: SocketAddr, raw: &str) -> String {
    use std::io::{Read as _, Write as _};
    let mut sock = TcpStream::connect(addr).expect("connect to the test server");
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    sock.write_all(raw.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = sock.read_to_string(&mut out);
    out
}

fn post(addr: SocketAddr, body: &str) -> String {
    http(
        addr,
        &format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn test_server() -> (SocketAddr, Arc<Spy>) {
    let spy = Spy::new();
    let addr = serve("127.0.0.1", 0, spy.clone()).expect("bind an ephemeral port");
    (addr, spy)
}

#[test]
fn audit_http_rejects_ambiguous_framing_before_dispatch() {
    let (addr, spy) = test_server();
    let body = request("getchaininfo", "[]");
    let base = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for extra in [
        "Content-Length: 0\r\n",
        "content-length: 1\r\n",
        "Host: attacker.example\r\n",
        "Content-Type: text/plain\r\n",
        "Content-Length : 0\r\n",
        " folded: value\r\n",
        "missing-colon\r\n",
        "X-Invalid: control\x01\r\n",
    ] {
        let response = http(addr, &format!("{base}{extra}\r\n{body}"));
        assert!(response.starts_with("HTTP/1.1 400"), "{extra:?}: {response}");
        assert_eq!(spy.last(), None, "malformed HTTP reached the backend");
    }
    // Positive control: the same body with ordinary framing still dispatches.
    assert!(http(addr, &format!("{base}\r\n{body}")).starts_with("HTTP/1.1 200"));
    assert_eq!(spy.last(), Some(RpcRequest::ChainInfo));
}

#[test]
fn audit_http_content_length_uses_decimal_digits_only() {
    let (addr, spy) = test_server();
    for length in ["+2", "-1", "2, 2", "", "184467440737095516160", "two"] {
        let response = http(addr, &format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n{{}}"
        ));
        assert!(response.starts_with("HTTP/1.1 400"), "{length:?}: {response}");
        assert_eq!(spy.last(), None);
    }
}

#[test]
fn audit_http_header_limit_includes_the_terminator() {
    let (addr, spy) = test_server();
    let body = request("getchaininfo", "[]");
    let prefix = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Padding: ",
        body.len()
    );
    let padding = MAX_HEADER_BYTES - prefix.len() - 4;
    let exact = format!("{prefix}{}\r\n\r\n{body}", "a".repeat(padding));
    assert!(http(addr, &exact).starts_with("HTTP/1.1 200"));
    assert_eq!(spy.last(), Some(RpcRequest::ChainInfo));
    let oversized = format!("{prefix}{}\r\n\r\n{body}", "a".repeat(padding + 1));
    assert!(http(addr, &oversized).starts_with("HTTP/1.1 431"));
}

#[test]
fn audit_http_request_line_must_be_complete() {
    let (addr, spy) = test_server();
    for line in ["POST", "POST /", "POST / HTTP/9.9", "POST / HTTP/1.1 extra", "POST  HTTP/1.1"] {
        let response = http(addr, &format!(
            "{line}\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        ));
        assert!(response.starts_with("HTTP/1.1 400"), "{line:?}: {response}");
        assert_eq!(spy.last(), None);
    }
}

#[test]
fn audit_rpc_trickling_body_cannot_renew_request_deadline() {
    use std::net::{Shutdown, TcpListener};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    // The head completes immediately, then the peer keeps making progress
    // more frequently than the timeout. A per-read timeout accepts this until
    // the peer closes; one shared deadline returns 408 while it is trickling.
    client.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n ").unwrap();
    let writer = thread::spawn(move || {
        for _ in 0..40 {
            thread::sleep(Duration::from_millis(20));
            if client.write_all(b" ").is_err() { break; }
        }
        let _ = client.shutdown(Shutdown::Write);
    });
    let policy = HostPolicy { allowed: vec!["localhost".into()] };
    let result = read_request_until(&mut server, &policy, Instant::now() + Duration::from_millis(300));
    drop(server);
    writer.join().unwrap();
    assert!(matches!(result, Err(HttpError { status: 408, .. })), "a slow body renewed its budget");
}

#[test]
fn audit_rpc_expired_deadline_refuses_even_buffered_input() {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    client.write_all(b"already buffered").unwrap();
    let error = read_before_deadline(&mut server, &mut [0; 1], Instant::now()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn a_real_post_gets_a_real_json_rpc_response() {
    let (addr, spy) = test_server();
    let response = post(addr, &request("getchaininfo", "[]"));

    assert!(response.starts_with("HTTP/1.1 200 OK"), "got {response}");
    assert!(response.contains("Content-Type: application/json"));
    let body = response.split("\r\n\r\n").nth(1).expect("a response body");
    let v = parse_json(body).expect("the body must be JSON");
    assert_eq!(v.get("result").unwrap().as_str(), Some("ok"));
    assert_eq!(spy.last(), Some(RpcRequest::ChainInfo));

    // Content-Length must match the body exactly, or a client blocks waiting
    // for bytes that never come.
    let declared: usize = response
        .split("Content-Length: ")
        .nth(1)
        .and_then(|s| s.split("\r\n").next())
        .and_then(|s| s.parse().ok())
        .expect("a Content-Length header");
    assert_eq!(declared, body.len());
}

#[test]
fn the_server_binds_loopback_when_asked_for_loopback() {
    let (addr, _spy) = test_server();
    assert!(
        addr.ip().is_loopback(),
        "the default bind must be loopback — this port has no authentication"
    );
}

#[test]
fn http_that_is_not_a_json_rpc_post_is_answered_not_dropped() {
    let (addr, _) = test_server();

    // GET is refused with a status, not a hang or a panic. Refused on the
    // method check alone, before the browser-request gate even runs — so
    // `Host: x` (which the gate would refuse on its own) does not matter
    // here.
    let r = http(addr, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(r.starts_with("HTTP/1.1 405"), "got {r}");

    // POST with no Content-Length cannot be read. `Host`/`Content-Type` must
    // pass the browser-request gate (R1 A3-M4) for this to reach the check
    // actually under test.
    let r = http(addr, "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\r\n{}");
    assert!(r.starts_with("HTTP/1.1 411"), "got {r}");

    // An over-large declared body is refused before it is read.
    let r = http(
        addr,
        &format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        ),
    );
    assert!(r.starts_with("HTTP/1.1 413"), "got {r}");

    // Chunked encoding is not implemented and says so rather than parsing
    // chunk headers as JSON. Checked mid-header-loop, before the gate, so
    // `Host: x` does not matter here either.
    let r = http(addr, "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
    assert!(r.starts_with("HTTP/1.1 411"), "got {r}");

    // Every refusal still carries a JSON-RPC error body, so a client that only
    // reads bodies still learns what happened.
    let body = r.split("\r\n\r\n").nth(1).unwrap_or("");
    let v = parse_json(body).expect("even an HTTP-level refusal answers JSON-RPC");
    assert_eq!(error_code(&v), Some(-32600));
}

// ─── The browser-request gate (R1 A3-M4): Content-Type + Origin + Host ────
//
// The legacy G3 RPC's H-R3-5 fix hardened ONLY that binary's RPC — this one
// had none of this until now, which is exactly the gap the finding names.

/// A well-behaved, non-browser request (`Host: 127.0.0.1`, no `Origin`,
/// `Content-Type: application/json`) is unaffected by the gate. The standing
/// control for every refusal test below: without it, "the gate refuses X"
/// would be indistinguishable from "the gate refuses everything".
#[test]
fn the_gate_admits_an_ordinary_non_browser_request() {
    let (addr, _spy) = test_server();
    let r = post(addr, &request("getchaininfo", "[]"));
    assert!(r.starts_with("HTTP/1.1 200"), "got {r}");
}

/// A `Host` that does not name this server's bound address (loopback or
/// `localhost`) is refused — the DNS-rebinding defence. A page at an
/// attacker-registered public hostname that resolves to 127.0.0.1 makes the
/// browser send that hostname in `Host`, on a connection that really did
/// land on loopback; only comparing `Host` itself (not the peer address)
/// catches that.
#[test]
fn a_host_that_does_not_match_the_bind_is_refused() {
    let (addr, _spy) = test_server();
    let r = http(
        addr,
        &format!(
            "POST / HTTP/1.1\r\nHost: evil.example\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            request("getchaininfo", "[]").len(),
            request("getchaininfo", "[]"),
        ),
    );
    assert!(r.starts_with("HTTP/1.1 403"), "got {r}");
    let v = parse_json(r.split("\r\n\r\n").nth(1).unwrap_or("")).expect("JSON-RPC error body");
    assert_eq!(error_code(&v), Some(-32600));
}

/// `localhost` and the loopback IP literal are both accepted — either
/// spelling a non-browser client or an operator's own tooling might use.
#[test]
fn loopback_and_localhost_are_both_accepted_hosts() {
    let (addr, _spy) = test_server();
    for host in ["127.0.0.1", "localhost"] {
        let body = request("getchaininfo", "[]");
        let r = http(
            addr,
            &format!(
                "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len(),
            ),
        );
        assert!(r.starts_with("HTTP/1.1 200"), "Host: {host} got {r}");
    }
}

/// ANY `Origin` header is refused, regardless of its value — including one
/// that names this exact server. This RPC has no browser-request use case:
/// curl, a wallet, a monitoring script never send `Origin` at all, so its
/// mere presence is refused rather than checked against an allowlist.
#[test]
fn a_request_carrying_any_origin_is_refused() {
    let (addr, _spy) = test_server();
    for origin in ["http://evil.example", "http://127.0.0.1", "null"] {
        let body = request("getchaininfo", "[]");
        let r = http(
            addr,
            &format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {origin}\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len(),
            ),
        );
        assert!(r.starts_with("HTTP/1.1 403"), "Origin: {origin} got {r}");
    }
}

/// `Content-Type` must be `application/json` — a `text/plain` body (or any
/// other type) is refused even with an otherwise-correct request.
/// `; charset=utf-8` and similar parameters are still accepted.
#[test]
fn content_type_must_be_application_json_ignoring_parameters() {
    let (addr, _spy) = test_server();
    let body = request("getchaininfo", "[]");

    let r = http(
        addr,
        &format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len(),
        ),
    );
    assert!(r.starts_with("HTTP/1.1 415"), "got {r}");

    let r = http(
        addr,
        &format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Content-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}",
            body.len(),
        ),
    );
    assert!(r.starts_with("HTTP/1.1 200"), "got {r}");
}

/// **The CORS "simple request" shape.** A browser sends a cross-origin POST
/// with NO preflight when its `Content-Type` is one of the three whitelisted
/// simple values — `text/plain`, `application/x-www-form-urlencoded`, or
/// `multipart/form-data` — and it ALWAYS attaches `Origin` to a cross-origin
/// fetch/XHR. This is exactly that shape, from a page at an unrelated
/// origin, and it must be refused: not because of the CORS response headers
/// this server does not send (a browser cannot read the body of a
/// same-origin-policy-blocked response either way — the danger here is a
/// STATE-CHANGING call like `sendrawtransaction` firing regardless of
/// whether the attacker's page can read the answer), but because the
/// request never gets far enough to be admitted at all: `text/plain` fails
/// the Content-Type gate on its own, and the `Origin` header fails
/// independently even if a future change ever widened the allowed types.
#[test]
fn a_cors_simple_request_shape_is_refused() {
    let (addr, _spy) = test_server();
    let body = request("getchaininfo", "[]");
    let r = http(
        addr,
        &format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://attacker.example\r\n\
             Content-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
            body.len(),
        ),
    );
    assert!(
        r.starts_with("HTTP/1.1 403") || r.starts_with("HTTP/1.1 415"),
        "a CORS simple-request shape must be refused, got {r}"
    );
}

/// The operator allowlist (`BLOCH_RPC_HOST_ALLOWLIST`) accepts an extra
/// hostname, and only that name — not an arbitrary caller's choice.
///
/// Exercise the parsed value directly: mutating process-global environment
/// from a parallel test can change the policy used by unrelated RPC servers.
#[test]
fn the_host_allowlist_env_var_adds_exactly_the_named_hosts() {
    let hosts = HostPolicy::with_extra("127.0.0.1", Some(" rpc.internal , 10.0.0.5 "));
    assert!(hosts.allows(Some("rpc.internal")), "an allowlisted host must be accepted");
    assert!(hosts.allows(Some("10.0.0.5:8080")), "allowlist entries ignore a port too");
    assert!(!hosts.allows(Some("evil.example")), "an unlisted host must still be refused");
}

#[test]
fn host_policy_rejects_malformed_authorities_instead_of_allowed_prefixes() {
    let hosts = HostPolicy {
        allowed: vec!["localhost".into(), "::1".into()],
    };

    for valid in ["localhost", "LOCALHOST:8080", "[::1]", "[::1]:8080"] {
        assert!(hosts.allows(Some(valid)), "valid Host authority was refused: {valid}");
    }
    for malformed in [
        "",
        "localhost:",
        "localhost:anything",
        "localhost:65536",
        "localhost:80:90",
        "local host",
        "user@localhost",
        "[::1",
        "[::1]suffix",
        "[::1]:",
        "[::1]:anything",
        "[::1]:65536",
        "[::1]::8080",
    ] {
        assert!(
            !hosts.allows(Some(malformed)),
            "malformed Host authority extracted an allowed prefix: {malformed}",
        );
    }
}

#[test]
fn a_body_that_is_not_utf8_is_a_parse_error_not_a_dropped_connection() {
    let (addr, _) = test_server();
    use std::io::{Read as _, Write as _};
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let head = "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 3\r\n\r\n";
    sock.write_all(head.as_bytes()).unwrap();
    sock.write_all(&[0xff, 0xfe, 0xfd]).unwrap();
    let mut out = String::new();
    let _ = sock.read_to_string(&mut out);

    assert!(out.starts_with("HTTP/1.1 200"), "got {out}");
    let v = parse_json(out.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(error_code(&v), Some(-32700));
}

#[test]
fn a_body_split_across_packets_is_reassembled() {
    let (addr, spy) = test_server();
    use std::io::{Read as _, Write as _};
    let body = request("getblockbyslot", "[41290]");
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    sock.write_all(
        format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    )
    .unwrap();
    // Deliberately dribble the body in two writes: a reader that assumed one
    // read per request would truncate the JSON here.
    let (a, b) = body.split_at(body.len() / 2);
    sock.write_all(a.as_bytes()).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    sock.write_all(b.as_bytes()).unwrap();

    let mut out = String::new();
    let _ = sock.read_to_string(&mut out);
    assert!(out.starts_with("HTTP/1.1 200"), "got {out}");
    assert_eq!(spy.last(), Some(RpcRequest::BlockBySlot(41_290)));
}

// ─── getbuildinfo: which binary is answering ────────────────────────────────
//
// These guards were written against the failure they are for. Three fleet
// boxes once ran three different binaries and all reported the same version
// string; a published release was an abandoned branch while the fleet ran
// something else; and on 2026-09-02 both public archivals answered
// `getmempoolinfo` with four fields where this build emits six. Every one of
// those is a case where a node's self-report was true and useless.
//
// So the bar for these tests is not "the method returns JSON". It is that the
// identity is derived from the tree, that it is honest about which parts are
// assertions, and that it says nothing an operator would refuse to publish.

/// The method routes, and it routes to something that reads no chain state.
#[test]
fn getbuildinfo_routes() {
    let spy = Spy::new();
    let b = spy.as_ref();
    call(b, &request("getbuildinfo", "[]"));
    assert_eq!(spy.last(), Some(RpcRequest::BuildInfo));

    // Params are ignored rather than rejected: this method asks nothing of the
    // caller, and an integrator sending `null` or a stray array must not get a
    // parse error for a question with no arguments.
    assert_eq!(route("getbuildinfo", None).unwrap(), RpcRequest::BuildInfo);
    assert_eq!(
        route("getbuildinfo", Some(&Json::Arr(vec![Json::u(1)]))).unwrap(),
        RpcRequest::BuildInfo
    );
}

/// Every field a partner is told to compare is present and non-empty.
///
/// A missing field would degrade silently: a client comparing two nodes on a
/// key neither of them emits sees them agree.
#[test]
fn getbuildinfo_reports_the_fields_a_partner_compares() {
    let v = build_info_json();
    for k in [
        "build_version",
        "package_version",
        "commit",
        "commit_source",
        "tree_state",
        "source_digest",
        "source_digest_alg",
        "source_digest_scope",
        "source_files",
        "source_bytes",
        "rustc",
        "cargo",
        "profile",
        "target",
        "build_environment_digest",
        "build_environment_digest_alg",
        "build_environment_scope",
        "build_environment_fields",
        "build_tool_binaries_hashed",
        "build_sysroot_components_hashed",
        "build_configured_tool_binaries_hashed",
        "build_default_linker_binaries_hashed",
        "build_linker_binaries_hashed",
        "digest_note",
    ] {
        let f = v.get(k).unwrap_or_else(|| panic!("getbuildinfo has no `{k}`"));
        let s = f.as_str().unwrap_or_else(|| panic!("`{k}` must be a string"));
        assert!(!s.is_empty(), "`{k}` must not be empty");
    }

    assert_eq!(v.get("source_digest_alg").unwrap().as_str(), Some("sha3-256"));
    assert_eq!(
        v.get("build_environment_digest_alg").unwrap().as_str(),
        Some("sha3-256")
    );
    let source_scope = v.get("source_digest_scope").unwrap().as_str().unwrap();
    assert!(source_scope.contains("macros"));
    assert!(source_scope.contains("rust-toolchain.toml"));

    // `commit_source` is the field that separates evidence from assertion.
    // Anything outside this set means the build script grew a case nobody
    // taught a client to read.
    let cs = v.get("commit_source").unwrap().as_str().unwrap();
    assert!(
        ["git", "asserted", "none"].contains(&cs),
        "commit_source must be git|asserted|none, got {cs}"
    );
    let ts = v.get("tree_state").unwrap().as_str().unwrap();
    assert!(
        ["clean", "asserted-clean", "modified", "unverified", "unknown"].contains(&ts),
        "tree_state must be clean|asserted-clean|modified|unverified|unknown, got {ts}"
    );

    // The bound rides with the answer, so a client cannot read the digest as
    // proof without having been told otherwise in the same object.
    let note = v.get("digest_note").unwrap().as_str().unwrap();
    assert!(note.contains("not proof"), "the digest must ship with its bound: {note}");
}

/// The digest is a real digest of a real tree, not a placeholder.
///
/// This is the test that would have caught the whole method being cosmetic.
/// `unavailable` is a legitimate runtime answer when the crate is built out of
/// a vendored copy with no workspace around it — but a workspace build that
/// reports it means the build script silently failed to find the tree, and the
/// identity everyone is about to rely on is a constant string.
#[test]
fn getbuildinfo_digest_is_computed_not_typed() {
    let v = build_info_json();
    let d = v.get("source_digest").unwrap().as_str().unwrap();
    assert_eq!(d.len(), 64, "sha3-256 is 64 hex characters, got {d:?}");
    assert!(
        d.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "digest must be lowercase hex: {d}"
    );
    // Not the digest of the empty string, and not all one character.
    assert_ne!(d, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
    assert!(d.chars().collect::<std::collections::HashSet<_>>().len() > 4);

    // The tree it hashed must be this repository's, at the order of magnitude
    // it actually has. A digest over three files would pass every assertion
    // above and cover none of the consensus crates.
    let files: u64 = v.get("source_files").unwrap().as_str().unwrap().parse().unwrap();
    let bytes: u64 = v.get("source_bytes").unwrap().as_str().unwrap().parse().unwrap();
    assert!(files > 100, "digest scope covers only {files} files — it lost the tree");
    assert!(bytes > 1_000_000, "digest scope covers only {bytes} bytes — it lost the tree");
}

/// Compiler flags and wrappers are build inputs even though they are not
/// source. Their values must be comparable without being exposed verbatim.
#[test]
fn getbuildinfo_carries_a_bounded_build_environment_fingerprint() {
    let v = build_info_json();
    let d = v
        .get("build_environment_digest")
        .unwrap()
        .as_str()
        .unwrap();
    assert_eq!(d.len(), 64, "sha3-256 is 64 hex characters, got {d:?}");
    assert!(
        d.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "environment digest must be lowercase hex: {d}"
    );
    let fields: usize = v
        .get("build_environment_fields")
        .unwrap()
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(fields >= 4, "compiler, Cargo, profile and target must be bound");
    let scope = v
        .get("build_environment_scope")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(scope.contains("values hashed"));
    assert!(scope.contains("not directly disclosed"));
    assert!(scope.contains("executable bytes"));
    assert!(scope.contains("configured linker/compiler/archive/wrapper bytes"));
    assert!(scope.contains("compiler delegated by known wrappers"));
    assert!(scope.contains("C compiler and archiver selected by cc-rs even when"));
    assert!(scope.contains("selected freestanding or WASI native input-tree contents"));
    assert!(scope.contains("explicitly selected linker"));
    assert!(scope.contains("platform default linker observed from a target link probe"));
    assert!(scope.contains("implicit native search and dynamic loader variables"));
    assert_eq!(
        v.get("build_tool_binaries_hashed").unwrap().as_str(),
        Some("2"),
        "workspace builds must bind both selected tool executables",
    );
    let sysroot_components: usize = v
        .get("build_sysroot_components_hashed")
        .unwrap()
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        sysroot_components >= 2,
        "workspace builds must bind rustc and at least one target libstd component",
    );
    let configured_tool_binaries: usize = v
        .get("build_configured_tool_binaries_hashed")
        .unwrap()
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        configured_tool_binaries <= fields,
        "configured tool fingerprints must be part of the environment fields",
    );
    let configured_linker_binaries: usize = env!("BLOCH_BUILD_CONFIGURED_LINKER_BINARIES")
        .parse()
        .unwrap();
    assert!(
        configured_linker_binaries <= configured_tool_binaries,
        "configured linker fingerprints must be part of the configured tool fingerprints",
    );
    let default_linker_binaries: usize = v
        .get("build_default_linker_binaries_hashed")
        .unwrap()
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        default_linker_binaries == 1 || configured_linker_binaries > 0,
        "a native workspace build must bind either its configured linker or rustc's observed default linker",
    );
    assert_eq!(
        v.get("build_linker_binaries_hashed").unwrap().as_str(),
        Some("1"),
        "a native workspace build must bind exactly one effective linker",
    );
}

/// Nothing here is anything an operator would refuse to publish.
///
/// The constraint is not decorative: this method is meant to be answered to an
/// exchange over an open port, so a field that carried a data directory, a home
/// directory or a peer id would turn an identity endpoint into a disclosure.
#[test]
fn getbuildinfo_leaks_nothing_operational() {
    let json = build_info_json().to_string();

    // Absolute paths, in any of the shapes this crate is built under.
    for probe in ["/Users", "/home", "/root", "/var", "/private/tmp", "C:\\"] {
        assert!(!json.contains(probe), "getbuildinfo leaked a path fragment {probe}: {json}");
    }
    // The build directory itself, whatever it happens to be on this machine.
    let manifest = env!("CARGO_MANIFEST_DIR");
    assert!(!json.contains(manifest), "getbuildinfo leaked the manifest dir: {json}");
    for comp in manifest.split('/').filter(|c| c.len() > 3) {
        // Every component of the build path — the username among them — must
        // be absent. `crates` and `bloch-pos-node` are repository-relative
        // names, not machine facts. "workspace" is also a fixed public word
        // in source_digest_scope, including when the checkout is /workspace.
        // Full absolute paths remain forbidden by the assertion above.
        if ["crates", "bloch-pos-node", "workspace"].contains(&comp) {
            continue;
        }
        assert!(
            !contains_path_component(&json, comp),
            "getbuildinfo leaked build-path component {comp:?}: {json}"
        );
    }
    // Environment the node is run with, and the things an operator holds.
    for probe in ["ssh", "PRIVATE", "secret", "mnemonic", "keystore", "validator_key"] {
        assert!(
            !json.to_lowercase().contains(&probe.to_lowercase()),
            "getbuildinfo mentions {probe}: {json}"
        );
    }
}

// Compare tokens, not substrings: GitHub builds under /home/runner/work,
// while the public source_digest_scope legitimately contains "workspace".
// Substring matching made the full CI suite fail on every such runner.
fn contains_path_component(text: &str, component: &str) -> bool {
    let is_component_char = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.');
    text.match_indices(component).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + component.len()..].chars().next();
        !before.is_some_and(is_component_char) && !after.is_some_and(is_component_char)
    })
}

#[test]
fn audit_build_path_detection_uses_whole_components() {
    assert!(!contains_path_component("workspace crates dir", "work"));
    assert!(contains_path_component("/home/runner/work/repo", "work"));
    assert!(contains_path_component(r#"{"builder":"runner"}"#, "runner"));
    assert!(contains_path_component("/Users/First Last/repo", "First Last"));
    assert!(!contains_path_component("a1b2c3d4", "b2c3"));
}

/// The identity survives the round trip a partner actually makes.
///
/// Testing `build_info_json()` directly would pass even if the method were
/// unreachable over the wire — which is precisely the state the release tag is
/// in today, where the whole machine-readable surface exists on branches and
/// answers -32601 in production.
#[test]
fn getbuildinfo_answers_over_the_json_rpc_envelope() {
    /// A backend that answers `BuildInfo` the way the engine does and nothing
    /// else, so this test covers the dispatcher and the formatter without
    /// standing a node up.
    struct Ident;
    impl RpcBackend for Ident {
        fn call(&self, req: RpcRequest) -> RpcResult {
            match req {
                RpcRequest::BuildInfo => Ok(build_info_json()),
                other => panic!("getbuildinfo must not decode to {other:?}"),
            }
        }
    }

    let out = call(&Ident, &request("getbuildinfo", "[]")).to_string();
    assert!(out.contains("\"source_digest\""), "not reachable over the envelope: {out}");
    assert!(out.contains("\"commit_source\""), "not reachable over the envelope: {out}");
    assert!(!out.contains("\"error\""), "getbuildinfo errored: {out}");
    // The envelope must carry the id back, or a client cannot match it.
    assert!(out.contains("\"id\":1"), "envelope lost the id: {out}");
}

// ─── 4. The refusal split, and `error.data` ─────────────────────────────────

/// **The two refusals must not share one code.**
///
/// This is the tripwire for the defect the split fixes: `Refusal::Invalid` and
/// `Refusal::PreviouslyRefused` both mapped to `TX_REFUSED`, so opposite advice
/// — "never resubmit these bytes" and "resubmit after slot N" — arrived under
/// one number, separable only by reading English. If someone collapses them
/// back onto one constant, this goes red on the first line.
#[test]
fn the_terminal_and_the_retryable_refusal_are_different_codes() {
    assert_ne!(
        TX_REFUSED, TX_REFUSED_RETRYABLE,
        "terminal and retryable refusals must never share a code: a client \
         branching on the number would be wrong for half of them"
    );
    // The numbers themselves are the published contract. -32008 in particular
    // is already in integrators' hands as "never resubmit"; it must not move.
    assert_eq!(TX_REFUSED, -32008, "-32008 is published as terminal; it cannot be redefined");
    assert_eq!(TX_REFUSED_RETRYABLE, -32009);
}

/// **`until_slot` must be machine-readable**, not a number embedded in prose.
///
/// The message is explicitly allowed to be reworded; the deadline is a value a
/// client computes with. If `error.data` stops carrying it, a client is back to
/// regexing `until slot 4242` out of a sentence — which is the failure mode
/// this whole change exists to end.
#[test]
fn a_retryable_refusal_carries_its_deadline_in_error_data() {
    let spy = Spy::failing(RpcError::tx_refused_retryable(
        4_242,
        "barred until slot 4242",
    ));
    // Any routable method: the backend answer is canned, and the point is
    // what the ENVELOPE does with an error that carries `data`.
    let raw = handle_body(&request("getblockcount", "[]"), spy.as_ref());
    let v = parse_json(&raw).expect("a response is always JSON");

    assert_eq!(error_code(&v), Some(TX_REFUSED_RETRYABLE));
    let data = v
        .get("error")
        .and_then(|e| e.get("data"))
        .expect("a retryable refusal must carry `error.data`");
    assert_eq!(
        data.get("until_slot").and_then(Json::as_u64),
        Some(4_242),
        "the deadline must be readable without parsing the message: {raw}"
    );
    assert_eq!(
        data.get("retryable"),
        Some(&Json::Bool(true)),
        "a generic client must be able to branch without a table of Bloch codes"
    );
    // A NUMBER, not a string: slot indexes are nowhere near 2^53, so the R3
    // string treatment for satoshis would only make a client parse twice.
    assert!(
        matches!(data.get("until_slot"), Some(Json::Num(_))),
        "until_slot must be a JSON number: {raw}"
    );
    // And it is really on the wire, in the literal bytes a client receives.
    assert!(
        raw.contains("\"code\":-32009") && raw.contains("\"until_slot\":4242"),
        "the wire bytes must carry both: {raw}"
    );
}

/// Every code that predates `data` keeps the exact wire shape it always had.
///
/// `error.data` is optional in JSON-RPC 2.0 §5.1, and an `error.data: null`
/// would be a third state a client has to tell apart from absence. A terminal
/// refusal in particular must carry nothing: "there is a deadline" is precisely
/// the fact it is denying.
#[test]
fn errors_without_structured_detail_emit_no_data_member() {
    for err in [
        RpcError::new(TX_REFUSED, "cannot be admitted; retrying will not help"),
        RpcError::new(BLOCK_NOT_FOUND, "no such block"),
        RpcError::no_wallet(),
    ] {
        let code = err.code;
        let spy = Spy::failing(err);
        let raw = handle_body(&request("getblockbyslot", "[5]"), spy.as_ref());
        let v = parse_json(&raw).unwrap();
        assert_eq!(error_code(&v), Some(code));
        assert!(
            v.get("error").unwrap().get("data").is_none(),
            "code {code} must emit no `data` member at all: {raw}"
        );
        assert!(!raw.contains("\"data\""), "not even as null: {raw}");
    }
}

// `getnodeversion` and its test were dropped here on 2026-09-02, deliberately.
//
// `dev/refusal-split-release-20260901` added a second method answering the
// question `getbuildinfo` above already answers, and the two branches merged
// with NO conflict in `rpc.rs` or `engine.rs` — both methods routed, both
// dispatched, one question with two answers on the wire. The surviving method
// is `getbuildinfo`; see `rpc::build_info_json` and the registry at
// `crates/bloch-pos-node/tests/rpc_method_registry.rs`. No alias was kept
// because nothing anywhere called `getnodeversion` — swept 2026-09-02 across
// every local and remote ref, it appeared only in the five files of its own
// branch, so there is no compatibility claim to honour and an alias would
// simply re-create the second name.

#[test]
fn audit_flat_json_amplification_and_composite_ids_are_refused() {
    let many = format!("[{}0]", "0,".repeat(16_384));
    assert_eq!(parse_json(&many), Err("too many JSON values"));
    let backend = Spy::new();
    for id in ["[]".to_owned(), "{}".to_owned(), format!("\"{}\"", "a".repeat(257))] {
        let reply = handle_body(&format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"getchaininfo\"}}"), backend.as_ref());
        assert!(reply.contains("-32600"), "{reply}");
    }
}

/// How many engine-queue permits `source` can still take right now.
fn free_engine_permits(backend: &EngineBackend, source: IpAddr) -> usize {
    let mut held = Vec::new();
    while let Some(permit) = backend.pending.reserve(source, MAX_ENGINE_CALLS_PER_IP) {
        held.push(permit);
    }
    held.len()
}

/// RPC-2. This test used to pin the opposite for queued calls: every permit
/// stayed taken after the HTTP timeout until the engine dropped the call, so
/// sixteen abandoned calls locked their source out for as long as the engine
/// was busy. Now a call the engine has STARTED still holds its permit past the
/// timeout (the work is still owed), and a call that was only queued gives its
/// permit back at the timeout and is skipped by the engine.
#[test]
fn audit_timed_out_rpc_work_remains_bounded_until_engine_drops_it() {
    let (tx, rx) = std::sync::mpsc::channel();
    let mut backend = EngineBackend::new(tx);
    backend.timeout = Duration::from_millis(300);
    let backend = std::sync::Arc::new(backend);
    let localhost = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let mut callers = Vec::new();
    for _ in 0..MAX_ENGINE_CALLS_PER_IP {
        let backend = backend.clone();
        callers.push(std::thread::spawn(move || backend.call(RpcRequest::ChainInfo)));
    }
    let pending: Vec<RpcCall> = (0..MAX_ENGINE_CALLS_PER_IP)
        .map(|_| match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
            crate::engine::EngineEvent::Rpc(call) => call,
            _ => panic!("expected an RPC request"),
        })
        .collect();
    let refused = backend.call(RpcRequest::ChainInfo).unwrap_err();
    assert!(refused.message.contains("queue is full"));

    // The engine reaches four of them before the HTTP side gives up.
    let started: Vec<StartedRpc> =
        pending.iter().take(4).map(|call| call.start().expect("still queued")).collect();
    for caller in callers {
        let error = caller.join().unwrap().unwrap_err();
        assert!(error.message.contains("did not answer"), "{}", error.message);
    }

    assert_eq!(
        free_engine_permits(&backend, localhost),
        MAX_ENGINE_CALLS_PER_IP - 4,
        "abandoned queued calls must release their permits; started ones must not",
    );
    for call in pending.iter().skip(4) {
        assert!(call.start().is_none(), "an abandoned call must not be executed");
    }
    drop(started);
    assert_eq!(free_engine_permits(&backend, localhost), MAX_ENGINE_CALLS_PER_IP);
    drop(pending);

    let next = {
        let backend = backend.clone();
        std::thread::spawn(move || backend.call(RpcRequest::ChainInfo))
    };
    let crate::engine::EngineEvent::Rpc(call) = rx.recv_timeout(Duration::from_secs(5)).unwrap() else {
        panic!("expected an RPC request");
    };
    let work = call.start().expect("a live call is claimed by the engine");
    assert_eq!(work.req, RpcRequest::ChainInfo);
    call.reply.send(Ok(Json::Null)).unwrap();
    assert_eq!(next.join().unwrap().unwrap(), Json::Null);
}

/// RPC-2: a queued call whose client hung up is abandoned at the next probe,
/// long before the engine timeout, and its permit comes back with it.
#[test]
fn rpc2_a_queued_call_whose_client_left_releases_its_permit() {
    let (tx, rx) = std::sync::mpsc::channel();
    let backend = std::sync::Arc::new(EngineBackend::new(tx));
    let source: IpAddr = "192.0.2.77".parse().unwrap();
    let began = Instant::now();
    let worker = {
        let backend = backend.clone();
        std::thread::spawn(move || {
            backend.call_from_connection(RpcRequest::ChainInfo, source, &|| true)
        })
    };
    let crate::engine::EngineEvent::Rpc(call) = rx.recv_timeout(Duration::from_secs(5)).unwrap() else {
        panic!("expected an RPC request");
    };
    assert_eq!(free_engine_permits(&backend, source), MAX_ENGINE_CALLS_PER_IP - 1);
    let error = worker.join().unwrap().unwrap_err();
    assert_eq!(error.code, NODE_UNAVAILABLE);
    assert!(error.message.contains("client disconnected"), "{}", error.message);
    assert!(
        began.elapsed() < ENGINE_TIMEOUT / 2,
        "a departed client must not hold its worker for the whole engine timeout",
    );
    assert_eq!(free_engine_permits(&backend, source), MAX_ENGINE_CALLS_PER_IP);
    assert!(call.start().is_none(), "the engine must skip the abandoned call");
}

#[test]
fn rpc_source_identity_survives_queueing_and_normalizes_mapped_ipv4() {
    let (tx, rx) = std::sync::mpsc::channel();
    let backend = std::sync::Arc::new(EngineBackend::new(tx));
    let ipv4: std::net::IpAddr = "192.0.2.61".parse().unwrap();
    let mapped: std::net::IpAddr = "::ffff:192.0.2.61".parse().unwrap();
    let expected = crate::net::verification_source_for_ip(ipv4);

    // More than the per-source queue cap: sequential completion must release
    // each permit, including across the two normalized address forms.
    for source in [ipv4, mapped].into_iter().cycle().take(32) {
        let worker = {
            let backend = backend.clone();
            std::thread::spawn(move || backend.call_from(RpcRequest::ChainInfo, source))
        };
        let crate::engine::EngineEvent::Rpc(call) =
            rx.recv_timeout(Duration::from_secs(5)).expect("queued RPC call")
        else {
            panic!("expected an RPC request");
        };
        assert_eq!(call.verification_source, Some(expected));
        call.reply.send(Ok(Json::Null)).unwrap();
        assert_eq!(worker.join().unwrap().unwrap(), Json::Null);
    }
}

// ─── RPC-2: response deadline, 503 on refusal, trusted proxies ──────────────

#[test]
fn rpc2_response_budget_scales_with_size_between_fixed_bounds() {
    const MIB: usize = 1024 * 1024;
    assert_eq!(response_timeout(0), Duration::from_secs(30));
    assert_eq!(response_timeout(MIB), Duration::from_secs(30));
    assert_eq!(response_timeout(10 * MIB), Duration::from_secs(160));
    assert_eq!(response_timeout(64 * MIB), Duration::from_secs(300));
    assert_eq!(response_timeout(usize::MAX), Duration::from_secs(300));
}

/// A reader that keeps taking a little is making "progress" on every write,
/// so a per-write timeout never fires. One deadline over the whole response
/// does, and the worker is free again.
#[test]
fn rpc2_slow_reader_is_cut_at_the_response_deadline() {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let reader = thread::spawn(move || {
        let mut chunk = [0u8; 512];
        let mut taken = 0usize;
        // About 50 KiB/s, for at most four seconds.
        for _ in 0..400 {
            match client.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => taken += n,
            }
            thread::sleep(Duration::from_millis(10));
        }
        taken
    });
    // Far more than loopback socket buffers can absorb on any platform.
    let body = " ".repeat(64 * 1024 * 1024);
    let began = Instant::now();
    let result = respond_until(
        &mut server,
        "HTTP/1.1 200 OK\r\n\r\n",
        &body,
        began + Duration::from_millis(400),
    );
    let elapsed = began.elapsed();
    drop(server);
    let taken = reader.join().unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(elapsed < Duration::from_secs(3), "the write outlived its deadline: {elapsed:?}");
    assert!(taken > 0, "the reader was meant to be slow, not absent");
    assert!(taken < body.len(), "the whole body was delivered; the test proved nothing");
}

/// Blocks `getchaininfo` until released, answers everything else at once, and
/// records the source address each call was attributed to.
struct Gate {
    entered: std::sync::atomic::AtomicUsize,
    open: Mutex<bool>,
    opened: std::sync::Condvar,
    sources: Mutex<Vec<IpAddr>>,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Gate {
            entered: std::sync::atomic::AtomicUsize::new(0),
            open: Mutex::new(false),
            opened: std::sync::Condvar::new(),
            sources: Mutex::new(Vec::new()),
        })
    }
    fn release(&self) {
        *self.open.lock().unwrap() = true;
        self.opened.notify_all();
    }
    fn wait_for_entered(&self, n: usize) {
        let until = Instant::now() + Duration::from_secs(10);
        while self.entered.load(std::sync::atomic::Ordering::SeqCst) < n {
            assert!(Instant::now() < until, "held requests never reached the backend");
            thread::sleep(Duration::from_millis(5));
        }
    }
    fn last_source(&self) -> Option<IpAddr> {
        self.sources.lock().unwrap().last().copied()
    }
}

impl RpcBackend for Gate {
    fn call(&self, req: RpcRequest) -> RpcResult {
        self.call_from(req, IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }
    fn call_from(&self, req: RpcRequest, source: IpAddr) -> RpcResult {
        self.sources.lock().unwrap().push(source);
        if matches!(req, RpcRequest::ChainInfo) {
            self.entered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut open = self.open.lock().unwrap();
            while !*open {
                open = self.opened.wait(open).unwrap();
            }
        }
        Ok(Json::s("ok"))
    }
}

fn forwarded_post(method: &str, forwarded: Option<&str>) -> String {
    let body = request(method, "[]");
    let forwarded = forwarded.map(|v| format!("X-Forwarded-For: {v}\r\n")).unwrap_or_default();
    format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         {forwarded}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// Open a connection, send a complete request and leave it waiting.
fn hold(addr: SocketAddr, raw: &str) -> TcpStream {
    let mut sock = TcpStream::connect(addr).expect("connect to the test server");
    sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    sock.write_all(raw.as_bytes()).unwrap();
    sock
}

/// A refused connection is told so. It used to be closed without a byte,
/// which a client cannot tell from a dead node.
///
/// No trusted proxy is configured here, so the differing `X-Forwarded-For`
/// values on the held requests must change nothing: all of them are one
/// source, the loopback peer.
#[test]
fn rpc2_full_listener_answers_503_with_retry_after() {
    let gate = Gate::new();
    let addr = serve_behind("127.0.0.1", 0, gate.clone(), TrustedProxies::default()).unwrap();
    let held: Vec<TcpStream> = (0..MAX_CONNECTIONS_PER_IP)
        .map(|i| hold(addr, &forwarded_post("getchaininfo", Some(&format!("198.51.100.{i}")))))
        .collect();
    gate.wait_for_entered(MAX_CONNECTIONS_PER_IP);
    assert_eq!(
        gate.last_source(),
        Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        "a forwarded header from an untrusted peer must be ignored",
    );

    // Read without sending: the refusal must not depend on the request.
    let mut refused = TcpStream::connect(addr).unwrap();
    refused.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut reply = String::new();
    let _ = refused.read_to_string(&mut reply);
    assert!(reply.starts_with("HTTP/1.1 503 Service Unavailable\r\n"), "{reply:?}");
    assert!(reply.contains("\r\nRetry-After: 1\r\n"), "{reply:?}");
    assert!(reply.contains("\r\nConnection: close\r\n"), "{reply:?}");
    let body = reply.split_once("\r\n\r\n").expect("a body").1;
    assert_eq!(error_code(&parse_json(body).unwrap()), Some(NODE_UNAVAILABLE));

    gate.release();
    for mut sock in held {
        let mut reply = String::new();
        let _ = sock.read_to_string(&mut reply);
        assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply:?}");
    }
    // Slots come back as the workers exit.
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let reply = http(addr, &forwarded_post("getblockcount", None));
        if reply.starts_with("HTTP/1.1 200 OK") {
            break;
        }
        assert!(Instant::now() < until, "the listener never recovered: {reply:?}");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn rpc2_trusted_proxy_list_accepts_only_ip_literals() {
    let proxies = TrustedProxies::parse(" 127.0.0.1 , ::1,, ::ffff:10.0.0.5 ").unwrap();
    assert!(proxies.contains("127.0.0.1".parse().unwrap()));
    assert!(proxies.contains("::ffff:127.0.0.1".parse().unwrap()), "mapped form is the same peer");
    assert!(proxies.contains("::1".parse().unwrap()));
    assert!(proxies.contains("10.0.0.5".parse().unwrap()));
    assert!(!proxies.contains("10.0.0.6".parse().unwrap()));
    assert!(!TrustedProxies::parse("").unwrap().contains("127.0.0.1".parse().unwrap()));
    for bad in ["10.0.0.0/8", "proxy.internal", "127.0.0.1:8080", "127.0.0.1;::1", "*"] {
        assert!(TrustedProxies::parse(bad).is_err(), "{bad} must be refused, not skipped");
    }
}

#[test]
fn rpc2_forwarded_client_is_the_rightmost_hop_that_is_not_a_trusted_proxy() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let lines = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let proxy = ip("127.0.0.1");
    let trusted = TrustedProxies::parse("127.0.0.1,10.0.0.5").unwrap();
    let none = TrustedProxies::default();
    let spoof = lines(&["203.0.113.7, 198.51.100.9"]);

    // Not configured, or not from a listed proxy: the header is not read.
    assert_eq!(none.client_for(proxy, &spoof), proxy);
    assert_eq!(trusted.client_for(ip("192.0.2.1"), &spoof), ip("192.0.2.1"));

    // From a trusted proxy: right-most, never the left-most (client-typed).
    assert_eq!(trusted.client_for(proxy, &spoof), ip("198.51.100.9"));
    // Trusted hops are skipped from the right, across field lines in order.
    assert_eq!(
        trusted.client_for(proxy, &lines(&["203.0.113.7", "198.51.100.9 ,10.0.0.5", "::ffff:127.0.0.1"])),
        ip("198.51.100.9"),
    );
    // Ports and brackets are tolerated; mapped IPv4 folds to IPv4.
    assert_eq!(trusted.client_for(proxy, &lines(&["198.51.100.9:4711"])), ip("198.51.100.9"));
    assert_eq!(trusted.client_for(proxy, &lines(&["[2001:db8::1]:4711"])), ip("2001:db8::1"));
    assert_eq!(trusted.client_for(proxy, &lines(&["[2001:db8::1]"])), ip("2001:db8::1"));
    assert_eq!(trusted.client_for(proxy, &lines(&["::ffff:198.51.100.9"])), ip("198.51.100.9"));

    // Nothing usable: fall back to the proxy's own (shared) bucket rather
    // than to anything further left.
    assert_eq!(trusted.client_for(proxy, &[]), proxy);
    assert_eq!(trusted.client_for(proxy, &lines(&["10.0.0.5, 127.0.0.1"])), proxy);
    assert_eq!(trusted.client_for(proxy, &lines(&["203.0.113.7, unknown"])), proxy);
    assert_eq!(trusted.client_for(proxy, &lines(&["203.0.113.7,"])), proxy);
    assert_eq!(trusted.client_for(proxy, &lines(&["203.0.113.7, _hidden, 10.0.0.5"])), proxy);
}

/// End to end through a listener that trusts its loopback peer: the forwarded
/// client is what the backend is told, and what the connection limit counts.
#[test]
fn rpc2_trusted_proxy_connections_are_limited_per_forwarded_client() {
    let gate = Gate::new();
    let trusted = TrustedProxies::parse("127.0.0.1").unwrap();
    let addr = serve_behind("127.0.0.1", 0, gate.clone(), trusted).unwrap();
    let crowded = "198.51.100.9";

    // The client-typed left-most entry varies; the hop the proxy appended
    // does not, so these are all one source.
    let held: Vec<TcpStream> = (0..MAX_CONNECTIONS_PER_IP)
        .map(|i| hold(addr, &forwarded_post("getchaininfo", Some(&format!("203.0.113.{i}, {crowded}")))))
        .collect();
    gate.wait_for_entered(MAX_CONNECTIONS_PER_IP);
    assert_eq!(gate.last_source(), Some(crowded.parse().unwrap()));

    let reply = http(addr, &forwarded_post("getblockcount", Some(&format!("192.0.2.200, {crowded}"))));
    assert!(reply.starts_with("HTTP/1.1 503 Service Unavailable\r\n"), "{reply:?}");
    assert!(reply.contains("\r\nRetry-After: 1\r\n"), "{reply:?}");
    assert!(reply.contains("-32004"), "{reply:?}");
    assert_eq!(gate.last_source(), Some(crowded.parse().unwrap()), "a refused request reached the backend");

    // Another client behind the same proxy is not locked out.
    let reply = http(addr, &forwarded_post("getblockcount", Some("198.51.100.10")));
    assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply:?}");
    assert_eq!(gate.last_source(), Some("198.51.100.10".parse().unwrap()));

    // No forwarded header: charged to the proxy itself, as without the option.
    let reply = http(addr, &forwarded_post("getblockcount", None));
    assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply:?}");
    assert_eq!(gate.last_source(), Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)));

    gate.release();
    drop(held);
}

/// Review RC-05: `getsecuritystatus` is answered only to a DIRECT loopback
/// caller. A request carrying any forwarding header, or arriving from a
/// declared trusted proxy, is refused with the plain "method not found" even
/// when its TCP peer (or the address the proxy forwarded) is loopback,
/// unless the operator gave `--security-status-remote`.
#[test]
fn a_status_request_through_any_proxy_is_refused() {
    use crate::sentinel::{test_sentinel, with_test_sentinel, Config};
    for relay in ["X-Forwarded-For", "forwarded", "X-REAL-IP", "Via", "x-forwarded-proto", "CF-Connecting-IP"] {
        assert!(is_relay_header(relay), "{relay}");
    }
    for plain in ["Host", "Content-Type", "Origin", "User-Agent", "X-Forwarded"] {
        assert!(!is_relay_header(plain), "{plain}");
    }

    let (tx, rx) = std::sync::mpsc::channel();
    let backend = EngineBackend::new(tx);
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"getsecuritystatus","params":[]}"#;
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    let not_found = envelope(Json::Num("1".into()), Err(RpcError::method_not_found("getsecuritystatus")));
    let local = test_sentinel(Config { status: true, ..Default::default() });
    with_test_sentinel(local, || {
        let direct = handle_body_from(body, &backend, Some((loopback, &|| false, false)), false);
        assert!(direct.contains("\"result\""), "a direct loopback caller is answered: {direct}");
        let relayed = handle_body_from(body, &backend, Some((loopback, &|| false, true)), false);
        assert_eq!(relayed, not_found, "a relayed loopback caller is not");
        assert_eq!(security_status_for_relayed(), Err(RpcError::method_not_found("getsecuritystatus")));
    });
    let remote = test_sentinel(Config { status: true, allow_remote_status: true, ..Default::default() });
    with_test_sentinel(remote, || {
        let relayed = handle_body_from(body, &backend, Some((loopback, &|| false, true)), false);
        assert!(relayed.contains("\"result\""), "the operator opted in: {relayed}");
    });
    // Sentinel off: the same answer as a node that never had it.
    assert_eq!(security_status_for_relayed(), Err(RpcError::method_not_found("getsecuritystatus")));
    assert!(rx.try_recv().is_err(), "nothing was queued for the consensus thread");
}

/// The header scan reports a forwarding header to `on_head`, and only then.
#[test]
fn the_request_head_reports_forwarding_headers() {
    let read = |extra: &str| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount"}"#;
        let request = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\n\r\n{body}",
            addr.port(),
            body.len()
        );
        let writer = std::thread::spawn(move || {
            let mut client = TcpStream::connect(addr).unwrap();
            client.write_all(request.as_bytes()).unwrap();
            client
        });
        let (mut sock, _) = listener.accept().unwrap();
        let hosts = HostPolicy::with_extra("127.0.0.1", None);
        let mut seen = None;
        let deadline = Instant::now() + Duration::from_secs(5);
        let out = read_request_attributed(&mut sock, &hosts, deadline, &mut |head| {
            if let Head::Parsed { relay_header, .. } = head {
                seen = Some(relay_header);
            }
            Ok(())
        });
        drop(writer.join());
        assert!(out.is_ok(), "the request is read");
        seen.expect("on_head ran")
    };
    assert!(!read(""), "no forwarding header");
    assert!(read("Via: 1.1 proxy\r\n"));
    assert!(read("Forwarded: for=127.0.0.1\r\n"));
    assert!(read("X-Forwarded-For: 127.0.0.1\r\n"));
}

/// Audit L2N-01: `getl2settlement.program` names the program set in force
/// and the pinned switch. On the mainnet L2 as installed today: the deployed
/// program ("initial"), the lifetime deposit cap, and a switch that is
/// pinned but neither armed nor final. The "switched" side of the report is
/// covered where the switch can be taken, in the consensus crate's tests
/// (`State::program_switched`, `State::supply_cap`).
#[test]
fn getl2settlement_reports_the_program_set_in_force() {
    use bloch_pos_committee::l2_settlement::{mainnet, State};
    let l2 = State::activated(mainnet::activation().expect("the mainnet activation is pinned")).unwrap();
    let json = l2_program_json(&l2);
    let text = |json: &Json, key: &str| json.get(key).and_then(Json::as_str).map(str::to_owned);
    let program = mainnet::PROGRAM.unwrap();
    assert_eq!(text(&json, "set").as_deref(), Some("initial"));
    assert_eq!(text(&json, "configuration"), Some(crate::codec::hex32(&program.identities[3])));
    assert_eq!(text(&json, "elf"), Some(crate::codec::hex32(&program.identities[4])));
    assert_eq!(text(&json, "vkey_koalabear"), Some(crate::codec::hex32(&program.identities[5])));
    assert_eq!(text(&json, "vkey_bn254"), Some(crate::codec::hex32(&program.identities[6])));
    assert_eq!(text(&json, "proof_policy"), Some(crate::codec::hex32(&program.proof_policy)));
    assert_eq!(text(&json, "supply_cap").as_deref(), Some("gross-minted"));
    let switch = json.get("switch").expect("the mainnet L2 has a pinned switch");
    assert_eq!(switch.get("activation_epoch"), Some(&Json::Null), "the gate is inert");
    assert_eq!(switch.get("taken"), Some(&Json::Bool(false)));
    assert_eq!(switch.get("final"), Some(&Json::Bool(false)), "candidate identities, not release values");
    let to = switch.get("to").unwrap();
    let pinned = mainnet::PROGRAM_SWITCH.unwrap();
    assert_eq!(text(to, "vkey_bn254"), Some(crate::codec::hex32(&pinned.to[3])));
    assert_eq!(text(to, "configuration"), Some(crate::codec::hex32(&pinned.to[0])));
    assert_eq!(text(to, "supply_cap").as_deref(), Some("outstanding"));
}

/// Audit L2N-01 (stop-gap): `getl2settlement.settler` reports the settler
/// set registered on the L2. On the mainnet L2 as installed today no set is
/// registered and the gate is inert; with a set, the report carries the hash
/// a rotation signs and the keys in signer order, and it follows the state
/// it is given (a rotated set reports the new hash).
#[test]
fn getl2settlement_reports_the_registered_settler_set() {
    use bloch_pos_committee::l2_settlement::{mainnet, settler, State};
    use bloch_pos_committee::transition::funded::ADMISSION_PQ_KEY_BYTES;
    use sha3::{Digest, Sha3_256};

    // Mainnet as installed: no set, inert gate, and the field is present in
    // the full report.
    let l2 = State::activated(mainnet::activation().expect("the mainnet activation is pinned")).unwrap();
    assert!(l2.settlers().is_empty(), "no settler set is installed by this build");
    let none = l2_settler_json(l2.settlers());
    assert_eq!(none.get("activation_epoch"), Some(&Json::Null), "the gate is inert");
    assert_eq!(none.get("registered"), Some(&Json::Bool(false)));
    assert_eq!(none.get("set_hash"), Some(&Json::Null));
    assert_eq!(none.get("max_keys").and_then(Json::as_u64), Some(settler::MAX_KEYS as u64));
    assert!(matches!(none.get("keys"), Some(Json::Arr(keys)) if keys.is_empty()));

    // A registered set of two keys, in signer order.
    let key = |tag: u8| vec![tag; ADMISSION_PQ_KEY_BYTES];
    let set = vec![key(7), key(9)];
    assert!(settler::valid_set(&set));
    let json = l2_settler_json(&set);
    let text = |json: &Json, key: &str| json.get(key).and_then(Json::as_str).map(str::to_owned);
    assert_eq!(json.get("registered"), Some(&Json::Bool(true)));
    assert_eq!(text(&json, "set_hash"), Some(crate::codec::hex32(&settler::set_hash(&set))));
    let Some(Json::Arr(keys)) = json.get("keys") else { panic!("keys is an array") };
    assert_eq!(keys.len(), 2);
    for (i, entry) in keys.iter().enumerate() {
        assert_eq!(entry.get("index").and_then(Json::as_u64), Some(i as u64));
        assert_eq!(text(entry, "key"), Some(crate::codec::hex(&set[i])));
        assert_eq!(text(entry, "sha3"), Some(crate::codec::hex32(&Sha3_256::digest(&set[i]).into())));
    }
    // What the report prints is a set file `bloch-pos l2-settler` accepts:
    // the keys, one per line, parse back to the same set and the same hash.
    let file: String = keys.iter().map(|entry| text(entry, "key").unwrap() + "\n").collect();
    assert_eq!(mainnet::settler_keys(&file), Some(set.clone()));

    // Order is part of the set, and a rotation is a different report.
    let rotated = vec![key(9), key(7)];
    let after = l2_settler_json(&rotated);
    assert_ne!(text(&after, "set_hash"), text(&json, "set_hash"));
    assert_eq!(text(&after, "set_hash"), Some(crate::codec::hex32(&settler::set_hash(&rotated))));
}

// ─── Access policy: read-only, API key, rate limit ─────────────────────────

fn keyed_post(method: &str, key_lines: &[&str]) -> String {
    let body = request(method, "[]");
    let keys: String = key_lines.iter().map(|k| format!("X-API-Key: {k}\r\n")).collect();
    format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         {keys}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

const TEST_API_KEY: &str = "0123456789abcdef0123456789abcdef";

fn access_with(read_only: bool, key: Option<&str>, rate: Option<u32>) -> Access {
    Access {
        read_only,
        api_key: key.map(Access::key_digest),
        rate: rate.map(RateLimit::new),
    }
}

/// The default policy is no policy: a request with no key, and one carrying a
/// stray key, are both served, and a write is routed as before.
#[test]
fn access_default_changes_nothing() {
    let spy = Spy::new();
    let addr = serve_with("127.0.0.1", 0, spy.clone(), TrustedProxies::default(), Access::default()).unwrap();
    assert!(http(addr, &keyed_post("getchaininfo", &[])).starts_with("HTTP/1.1 200 OK"));
    assert!(http(addr, &keyed_post("getchaininfo", &["whatever"])).starts_with("HTTP/1.1 200 OK"));
    assert!(Access::default().summary().is_empty());
    let reply = post(addr, &request("sendrawtransaction", r#"["00"]"#));
    assert!(!reply.contains(&WRITES_DISABLED.to_string()), "{reply}");
}

/// Read-only refuses the write by name, before decoding it, with its own
/// code; reads are untouched and nothing reaches the backend for the write.
#[test]
fn access_read_only_refuses_sendrawtransaction_only() {
    let spy = Spy::new();
    let addr = serve_with(
        "127.0.0.1", 0, spy.clone(), TrustedProxies::default(), access_with(true, None, None),
    ).unwrap();
    for params in [r#"["00"]"#, r#"["not hex at all"]"#, "[]"] {
        let reply = post(addr, &request("sendrawtransaction", params));
        assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
        let body = reply.split_once("\r\n\r\n").expect("a body").1;
        assert_eq!(error_code(&parse_json(body).unwrap()), Some(WRITES_DISABLED), "{reply}");
    }
    assert!(spy.last().is_none(), "a refused write reached the backend: {:?}", spy.last().is_some());
    let reply = post(addr, &request("getchaininfo", "[]"));
    assert!(reply.starts_with("HTTP/1.1 200 OK") && !reply.contains("\"error\""), "{reply}");
    assert!(matches!(spy.last(), Some(RpcRequest::ChainInfo)), "the read reached the backend");
    // The in-process dispatcher has no listener policy and is unchanged.
    let direct = call(spy.as_ref(), &request("sendrawtransaction", r#"["00"]"#));
    assert_ne!(error_code(&direct), Some(WRITES_DISABLED));
}

/// With a key configured: absent, wrong, prefix, extended and duplicated keys
/// are all 401/400 and never reach the backend; the exact key is served.
#[test]
fn access_api_key_is_required_and_exact() {
    let gate = Gate::new();
    gate.release();
    let addr = serve_with(
        "127.0.0.1", 0, gate.clone(), TrustedProxies::default(), access_with(false, Some(TEST_API_KEY), None),
    ).unwrap();
    let longer = format!("{TEST_API_KEY}0");
    for wrong in [&[][..], &[""], &["wrong"], &[&TEST_API_KEY[..31]], &[longer.as_str()], &[&TEST_API_KEY.to_uppercase()]] {
        let reply = http(addr, &keyed_post("getchaininfo", wrong));
        assert!(reply.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{wrong:?}: {reply}");
    }
    let reply = http(addr, &keyed_post("getchaininfo", &[TEST_API_KEY, TEST_API_KEY]));
    assert!(reply.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{reply}");
    assert_eq!(gate.last_source(), None, "a refused request reached the backend");

    let reply = http(addr, &keyed_post("getchaininfo", &[TEST_API_KEY]));
    assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
    assert!(gate.last_source().is_some());
}

#[test]
fn access_api_key_file_contents_are_bounded() {
    assert_eq!(Access::parse_api_key(&format!("  {TEST_API_KEY}\n")), Ok(TEST_API_KEY));
    assert!(Access::parse_api_key("").is_err());
    assert!(Access::parse_api_key("short-key").is_err());
    assert!(Access::parse_api_key(&"k".repeat(API_KEY_MAX_LEN + 1)).is_err());
    assert!(Access::parse_api_key("0123456789abcdef 0123456789abcdef").is_err());
    assert!(Access::parse_api_key("0123456789abcdef\u{e9}0123456789abcdef").is_err());
    for bad in ["", "0", "-1", "1.5", "10001", "ten"] {
        assert!(Access::parse_rate(bad).is_err(), "{bad}");
    }
    assert_eq!(Access::parse_rate("1"), Ok(1));
    assert_eq!(Access::parse_rate("10000"), Ok(10_000));
}

/// The bucket: a burst of 2n, then n per second, per source; an IPv6 /64 is
/// one source; a full table refuses a new source instead of waving it through.
#[test]
fn access_rate_limit_bucket_arithmetic() {
    let limit = RateLimit::new(5);
    let start = Instant::now();
    let a: IpAddr = "192.0.2.1".parse().unwrap();
    let b: IpAddr = "192.0.2.2".parse().unwrap();
    for i in 0..10 {
        assert!(limit.take(a, start), "burst request {i}");
    }
    assert!(!limit.take(a, start), "the 11th request in the same instant");
    assert!(limit.take(b, start), "another source has its own bucket");
    // 200 ms at 5/s is exactly one request.
    let later = start + Duration::from_millis(200);
    assert!(limit.take(a, later));
    assert!(!limit.take(a, later));

    // Audit of 2026-11-26: a client faster than one request per millisecond
    // is credited for the time between its requests. At 5000/s, a steady
    // 2000/s stream (0.5 ms apart) is under the limit and is never refused,
    // however long it runs; at 10000/s offered it settles at the limit.
    let fast = RateLimit::new(5_000);
    let c: IpAddr = "192.0.2.3".parse().unwrap();
    for i in 0..40_000u64 {
        assert!(fast.take(c, start + Duration::from_micros(i * 500)), "request {i} of a 2000/s stream");
    }
    let flood = RateLimit::new(5_000);
    let d: IpAddr = "192.0.2.4".parse().unwrap();
    let served = (0..100_000u64).filter(|i| flood.take(d, start + Duration::from_micros(i * 100))).count();
    // 10 s at 5000/s plus the 10000 burst, give or take one.
    assert!((59_999..=60_001).contains(&served), "{served}");
    // A refusal does not push recovery away: after the flood, one idle
    // millisecond buys the five requests it is worth (plus at most the
    // fraction the flood's last refusal left in the bucket), not zero.
    let after = start + Duration::from_micros(99_999 * 100 + 1_000);
    let recovered = (0..10).filter(|_| flood.take(d, after)).count();
    assert!((5..=6).contains(&recovered), "{recovered}");
    // A long idle period refills to the burst and no further.
    let much_later = start + Duration::from_secs(3_600);
    for _ in 0..10 {
        assert!(limit.take(a, much_later));
    }
    assert!(!limit.take(a, much_later));

    let v6a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
    let v6b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
    let one = RateLimit::new(1);
    assert!(one.take(v6a, start) && one.take(v6b, start));
    assert!(!one.take(v6a, start), "the same /64 shares one bucket");

    let full = RateLimit::new(1);
    for i in 0..RATE_TABLE_MAX {
        let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000u32 + i as u32));
        assert!(full.take(ip, start));
    }
    let newcomer: IpAddr = "198.51.100.77".parse().unwrap();
    assert!(!full.take(newcomer, start), "a full table of active sources admits no new one");
    assert!(full.take(newcomer, start + Duration::from_secs(10)), "refilled sources are forgotten");
}

/// End to end: past the burst the listener answers 429. A request without
/// the key, or one the browser gate refuses, spends nothing from the bucket,
/// so it cannot lock out the keyed client it shares a source with.
#[test]
fn access_rate_limit_answers_429_and_only_served_requests_spend() {
    let spy = Spy::new();
    let addr = serve_with(
        "127.0.0.1", 0, spy.clone(), TrustedProxies::default(), access_with(false, Some(TEST_API_KEY), Some(1)),
    ).unwrap();
    // Burst is 2 at 1/s. Twenty refused requests first: none may spend.
    for _ in 0..10 {
        let keyless = http(addr, &keyed_post("getchaininfo", &["wrong"]));
        assert!(keyless.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{keyless}");
        let body = request("getchaininfo", "[]");
        let browser = http(addr, &format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nOrigin: http://evil.example\r\nContent-Type: application/json\r\n\
             X-API-Key: {TEST_API_KEY}\r\nContent-Length: {}\r\n\r\n{body}", body.len()));
        assert!(browser.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{browser}");
    }
    let replies: Vec<String> = (0..6).map(|_| http(addr, &keyed_post("getchaininfo", &[TEST_API_KEY]))).collect();
    let served = replies.iter().filter(|r| r.starts_with("HTTP/1.1 200 OK")).count();
    let limited = replies.iter().filter(|r| r.starts_with("HTTP/1.1 429 Too Many Requests\r\n")).count();
    assert_eq!(served + limited, 6, "{replies:?}");
    // The burst of two is served whatever the machine's load; the refusals
    // above took nothing from it. A slow run may refill one or two more.
    assert!(served >= 2 && limited >= 1, "served {served}, limited {limited}");
}

/// A credential file that group or others can read is refused; an owner-only
/// one is read.
#[cfg(unix)]
#[test]
fn access_secret_files_must_be_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::temp_dir().join(format!("rpc-key-{}-{:?}", std::process::id(), std::thread::current().id()));
    std::fs::write(&path, format!("{TEST_API_KEY}\n")).unwrap();
    let name = path.to_str().unwrap();
    for open in [0o644, 0o640, 0o604, 0o660] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(open)).unwrap();
        let refusal = read_secret_file(name, "RPC API key").unwrap_err();
        assert!(refusal.contains("readable by group or others"), "{open:o}: {refusal}");
        assert!(!refusal.contains(TEST_API_KEY), "the refusal must not echo the key");
    }
    for owner_only in [0o600, 0o400] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(owner_only)).unwrap();
        assert_eq!(read_secret_file(name, "RPC API key").unwrap().trim(), TEST_API_KEY);
    }
    std::fs::remove_file(&path).unwrap();
    assert!(read_secret_file(name, "RPC API key").unwrap_err().contains("cannot read"));
}
