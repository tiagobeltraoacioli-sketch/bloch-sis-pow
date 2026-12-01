# Vault construction follow-up — 2026-09-17

## Explicit separate-deposit construction (BV-01, partial)

`construction::SeparatedDepositV1` is an experimental, opt-in construction for new outputs.
It requires distinct compressed deposit, delayed-spend and recovery public
keys, with a CSV delay of at least 144 blocks. Its deposit script uses the
separate deposit key; the trigger remains the existing branch-A/branch-B
script. Checked unvault construction rejects null outpoints, out-of-range
amounts, fees exceeding the deposit and dust outputs. These public parameters
are immutable after validation.

Persist the construction label `separated-deposit-v1`, the deposit public key
and all trigger parameters with the backup. This label is separate from the
V1/V2/V3 key-derivation selection. No existing derivation, funded address,
legacy script or service default changes. The shield API continues to expose
only its documented legacy construction; this new type is not exposed by HTTP.

The deposit secret must be independently generated offline, not recoverable
from a retained seed, and retained until all required signed transactions and
backup checks are complete. This library neither performs nor verifies that
ceremony. Distinct public keys do not prove independent generation or deletion.
A retained deposit key can bypass the trigger. A quantum attacker seeing its
public key and the revealed preimage may still forge a competing deposit spend;
key deletion is not a Bitcoin covenant and does not prevent that attack.

Regressions use real ECDSA/BIP-143 signatures with the existing narrow script
evaluator: the deposit accepts its separate key and rejects the retained hot
key, while branch A accepts the hot key and rejects the deposit key. These are
not Bitcoin Core/bitcoinconsensus or regtest qualification. Watchtower package
delivery, deletion ceremonies, recovery provenance and external validation
remain outstanding. Do not treat this as a deployable security product.

## Restore against the committed hash (BV-10, partial)

`preimage::restore_recovery_secret_v1` reuses the exact original HKDF domain and
requires the original key material, vault ID and independently retained recovery
hash. A mismatch returns an error; successful output has zeroizing ownership.
The caller must persist the derivation version and context. This does not
prevent reusing a vault ID/preimage or authenticate metadata from an untrusted
backup. Historical inputs are not silently changed during restoration.

`preimage::RecoveryContextV1` is the opt-in public backup envelope for this
metadata. Its canonical bounded encoding records the V1/V2/V3 key family,
Bitcoin network, non-empty vault ID and recovery hash. Restore derives exactly
the recorded family—never a guessed sequence—and requires both the expected
network and the funded vault's independently retained hash. Unknown tags,
truncation, trailing bytes and altered context fail closed. The record contains
no secret. New workflows can wrap it in `SignedRecoveryContextV1`, whose strict
bounded codec authenticates the exact context against an independently trusted
owner PQ public key before restore. The funded hash still must be retained
independently: a backup signature is not on-chain state. Neither form detects
reuse across separate backups; uniqueness and single-use lifecycle policy remain
the client's responsibility.

Knowing a preimage does not prove possession of a PQ key: the preimage can be
copied, delegated or learned from a witness. Bitcoin checks the preimage hash
and a classical signature, not a PQ signature. Single-use lifecycle enforcement
and a complete authenticated recovery manifest remain separate work.

## Checked transaction construction (BV-05/BV-08/BV-19, partial)

New callers can use `build_unvault_tx_checked`,
`build_branch_a_tx_checked`, and `build_clawback_tx_checked`. These entry points
reject null outpoints, values above Bitcoin's money range, subtraction
underflow, dust outputs, and fees above the conservative ten-percent safety
limit. New unvault and branch-A construction also requires compressed,
different hot/recovery keys and at least 144 blocks of CSV delay.
`p2wsh_sighash_checked` rejects an absent input index instead of panicking.

The historical unchecked functions retain their exact behavior for source and
funded-output compatibility; a regression pins their zero-delay and saturating
subtraction behavior. The shield API now uses only the checked functions for
new transaction responses. These checks are construction policy, not Bitcoin
consensus.

`build_clawback_fee_ladder_checked` adds a bounded, opt-in package of two to 32
strictly increasing replacement fees. Each transaction independently passes
the checked value/dust/fee rules and carries its own `SIGHASH_ALL` for offline
recovery-key signing. A keyless watchtower can receive the resulting finite
signed package without receiving the key. The builder does not estimate fees,
guarantee BIP-125 acceptance, distribute or refresh signed packages,
authenticate an anchor, or prove key independence.

## Public data exposure (BV-03, still partial)

Even public role keys and unvault intent are sensitive under this design's
quantum-exposure model. Construct locally and do not send them to an untrusted
remote service. Loopback binding, request minimization and TLS do not erase
prior disclosures or establish the claimed quantum property. The optional new
construction does not remove those assumptions.

## Evaluator relative-lock correction (BV-15, partial)

The narrow evaluator now measures block-based maturity against the actual input
`nSequence`, not merely the script's CSV minimum. A script requiring 144 blocks
with a signed input sequence of 288 must still fail at ages 144 and 287 and pass
at 288; the regression uses actual BIP-143 signatures for that transaction.
This follows [BIP-68](https://github.com/bitcoin/bips/blob/master/bip-0068.mediawiki).
It does not turn the evaluator into Bitcoin Core validation: full transaction
acceptance, time-based locks, script policy and regtest qualification remain
outside its supported model. Emitted default transaction bytes are unchanged.

# Review follow-up — 2026-12-01

Two items of the external review of 2026-11-27, corrected in the library.
Neither changes a derivation, a script, an address or a wire format.

## Checked preimage derivation (PV-02)

`preimage::derive_recovery_secret_checked` and `preimage::derive_recovery_checked`
are the entry points for a new vault. They refuse a PQ secret key shorter than
32 bytes (an empty key gives an `r` anyone can recompute) and a vault ID that
is empty or longer than 1024 bytes (an empty ID gives every vault of one key
the same `r`). Accepted input yields exactly the bytes of the unchecked
functions, which keep accepting everything so that an existing vault restores
with whatever it was built with. The 32-byte floor catches empty or truncated
material; it does not measure entropy. Uniqueness of the vault ID is still the
caller's responsibility.

Related and NOT corrected here (PV-01): V1 and V2 vault keys do not depend on
the network, so with them a vault ID reused on testnet and mainnet gives one
`r` for both, and spending the testnet vault reveals the mainnet hash-lock
preimage. Only V3 keys differ by network. A caller using V1 or V2 keys must
put the network in the vault ID. Changing the derivation would move the
addresses of funded vaults and needs a new, versioned format.

Also NOT corrected (PV-04): a signed anchor carries no sequence number or
expiry, so an old anchor of the same owner stays valid after the owner signs a
new one. A relying party must track which anchor is current by other means.
Adding a field changes the signed format.

## Unchecked builders and the test evaluator (V6)

`vault::build_unvault_tx`, `vault::build_branch_a_tx` and
`vault::build_clawback_tx` are deprecated: they subtract the fee with
saturation and check nothing, and exist only to reproduce an existing funded
vault. Their bytes are unchanged and still pinned by the regressions. The
`*_checked` functions no longer call them; both share a private body.

`script_eval` is compiled only for this crate's tests and under the new
`script-eval` feature, off by default. It is a narrow test interpreter, not
Bitcoin consensus, and a default build no longer exposes it.
