# Browser wallet module for signature suite 0x0003

This WASI module gives the Postern wallet its Vault account type: suite
`0x0003`, SLH-DSA-SHAKE-128s ‖ Falcon-1024 (hard fork 3, active on mainnet
since epoch 7360). It derives the account from its own 24-word phrase and
builds and signs the Genesis-4 transfer that spends from it. It reuses the
node's crates directly (`bloch_crypto::wallet::slh_account`,
`crypto::slhdsa_suite`, `PosTransaction::TransferV2`, `fee_market::charge`,
`checked_signing_root_for_network`), so the keys, the wire encoding, the
signing root, the fee and the txid are the node's own code. It does not submit
transactions, sign caller-supplied bytes or export secret keys.

It follows the L2 deposit signer (`tools/l2-deposit-wallet-wasm`): typed
arguments, a single-use review, the signer's own fee ceilings, and the same
memory hygiene. Its first version (commit `8ff42304`) had key derivation and a
generic `sign`; the generic method is gone.

## ABI

Exports `memory`, `sw_alloc`, `sw_free`, `sw_call`. A request is
`{"method": M, "args": {...}}`; a reply is `{"ok":true,"result":...}` or
`{"ok":false,"error":"..."}`, bounded to 1 MiB. Five WASI imports
(`random_get`, `environ_get`, `environ_sizes_get`, `fd_write`, `proc_exit`),
as the production wallet core.

| Method | Arguments | Reply |
|---|---|---|
| `core_version` | none | version string |
| `suite_info` | none | sizes, limits, `verifyGas`, `networkDomainHex`, `signingPlatform` |
| `new_mnemonic` | none | `mnemonic` (24 words) |
| `account_from_mnemonic` | `mnemonic`, `index`?, `testnet`? | `address`, `publicKeyHex`, `scriptHashHex`, `addressScriptHashHex` |
| `verify` | `publicKeyHex`, `messageHex`, `signatureHex` | `validWhenActive`, `validWhenInactive` |
| `transfer_review` | `publicKeyHex`, `toAddress`, `amountSat`, `utxos`, `baseFeeMillisatPerGas`, `tipMillisatPerGas`, `epoch` | the priced transfer: `feeSat`, `changeSat`, `spentSat`, `gas`, `declaredTxBytes`, `selectedUtxos`, `toScriptHashHex`, `changeScriptHashHex`, `signingRootHex`, `txid`, `reviewId`, ... |
| `transfer_sign` | the review arguments, `reviewId`, `mnemonic`, `index`?, optionally `feeSat` and `changeSat` | `transactionHex`, `txid`, `signingRootHex`, `feeSat`, `changeSat`, `sizeBytes`, `declaredTxBytes`, `signatureLen` |
| `transfer_cancel` | none | `cancelled` |

- `amountSat` and the two prices are canonical decimal strings. `epoch`, and
  `vout` and `valueSat` of a coin row, are a canonical decimal string or a
  JSON unsigned integer.
- `utxos`: 1 to 1,024 rows `{txidHex, vout, valueSat}`, optionally
  `scriptHashHex`. They are candidates; the module selects.
- `toAddress` is a mainnet `bloch1q...` address. The module parses it and
  verifies its checksum itself.
- Unknown fields are refused (`unsupported field`). `mnemonic` is not a review
  argument: reviewing never sees the phrase.
- `transactionHex` is what `sendrawtransaction` takes.

## Rules the module enforces itself

- **One typed operation.** The only bytes ever signed are the spend signing
  root of the transfer the module built from its own arguments. There is no
  method that signs a caller-supplied message or digest.
- **One review, one signature.** `transfer_review` stores a fingerprint of the
  whole witness-free transaction, the root that will be signed and the pricing
  context. `transfer_sign` consumes it, rebuilds the transfer from its own
  arguments and refuses any difference. `transfer_cancel`, a new review and
  any failed call withdraw it.
- **The key is the account's.** The phrase given to `transfer_sign` must
  derive exactly `publicKeyHex`, which must be a suite 0x0003 key.
- **Outputs.** The payment goes to the address form of the recipient's script
  hash (the 20 bytes the address encodes, then twelve zero bytes). Change goes
  only to the account's own address form, computed from its public key; no
  argument names a change destination. This is the form the wallet's balance
  view and Send index by (see the L2 deposit signer's "Change form").
- **Selection.** Coins largest first (equal values in outpoint order, so the
  order the page lists them in does not matter) until they cover the amount
  plus the fee of the transfer that spends exactly those coins; at most 128
  inputs. The fee is priced on a trial transfer with both outputs and a
  ceiling-length signature, and that size is what the transfer declares
  whether or not a change output survives (the production core's rule).
- **No dust.** The amount and any change are at least
  `MIN_TRANSFER_OUTPUT_SAT` (1,000 sat). Conservation is exact in consensus,
  so a remainder of 1 to 999 sat can neither be an output nor be left to the
  fee: the module takes one more coin, or refuses.
- **Exact conservation** is asserted before a review is returned:
  `spent = amount + change + fee`, with the fee `fee_market::charge` at the
  declared size.
- **Format.** Always the one-owner `TransferV2` (wire tag `0x06`): one witness
  for all inputs. A V1 transfer would carry, and pay for, one 9.3 KB witness
  per input.
- **Fee ceilings.** The tip may not exceed the base fee, and the whole fee may
  not exceed 0.1 BLCH (`MAX_FEE_SAT`), whatever prices the page reports.
- **After signing** the signature is verified under the consensus spend
  verifier, the signed bytes must decode back to the same transaction with
  the node's decoder, the declared size must cover the encoding and not
  exceed it past `TX_BYTES_DECLARE_SLACK`, and the root must not have moved.

## What a transfer costs

One witness of this suite is priced at `SLHDSA_FALCON_VERIFY_GAS` = 1,067,610
gas against 72,748 for a standard one (about 14.7 times), and reserves a
9,322-byte signature against 4,775.

| Inputs | Declared bytes | Gas | Fee at the floor price (10 millisat/gas) |
|---|---|---|---|
| 1 | 11,316 | 1,253,666 | 12,537 sat |
| 2 | 11,356 | 1,254,306 | 12,544 sat |
| 128 | 16,396 | 1,334,946 | 13,350 sat |

The 0.1 BLCH ceiling is first reached above about 797 times the floor price.

## The epoch-10400 flag day (2026-12-07)

Nothing a wallet spend signs changes at epoch 10400. The three gates armed
there change the committee seed, bound the transactions in a block and bind
validator static-key duty signatures to the network
(`docs/FLAG-DAY-E10400.md` §2: "Wallets, exchanges, pools: Nothing"). The
spend signing root would change only when
`params::SIGHASH_NETWORK_BINDING_ACTIVATION_EPOCH` arms; it is `u64::MAX`.

The module still takes the including block's `epoch` and signs
`checked_signing_root_for_network(epoch, mainnet domain)`, the function the
transition and the mempool door call, so a rebuild against a release that
arms that gate binds the network with no code change here. The mainnet domain
is pinned (`DOMAIN`; a test recomputes it from `genesis/mainnet.manifest`).

Tests on both sides of the epoch: the module's
`the_flag_day_at_epoch_10400_changes_nothing_a_spend_signs`, and the node's
`engine::slh_wallet_module_tests`, where the real mempool door
(`engine::admissible`) admits the module's transfers at 7360, 9888, 10399,
10400 and 10401 and refuses them at 7359.

## Signing platform

`bloch-crypto` refuses to sign on a target where the constant-time argument of
the integer-only Falcon signer has not been reviewed, unless the build opts in
(review F2, commit `0d092199`). wasm32 is such a target. This crate's manifest
opts in for the wasm32 target only, and gives the reasons there; a native
build of this crate stays on the reviewed rule. Signing goes through the
wallet's entry point (`wallet::Keypair::sign_fitting`), so the platform rule,
the refusal to sign under a seeded RNG scope and verify-before-release apply
here as in the command-line wallet. No constant-time claim is made for
wasm32. `suite_info.signingPlatform` reports `arch`, `reviewed` and
`signingPermitted`, so the wallet can tell its user.

## Secret material in memory

The module holds no session: the phrase arrives with `account_from_mnemonic`
and `transfer_sign` and is wiped from the request as soon as it is parsed.
After every `sw_call` the WASM artifact has wiped every heap block that was
freed (a zeroing global allocator), overwrites the stack below the entry point
(896 KiB of the 1 MiB stack) and overwrites the seeded-RNG slot of
`pqcrypto-internals`, which keeps the ChaCha20 state keyed with the account
sub-seed after key derivation. The host owns its own copies (the JavaScript
strings it passed).

## What the module cannot know

- Whether the network accepts the suite. The host asks the chain and refuses
  to create or pay a 0x0003 address while the gate is closed.
- Whether the coins exist, belong to the key and hold the stated values. The
  node decides at inclusion; a wrong value fails conservation there.
- The base fee of the including block. Consensus requires exact conservation
  at that block's base fee, so a base-fee move between review and inclusion
  invalidates the transfer and it must be rebuilt.

## Build

Use the repository-pinned Rust 1.94.1 and an official WASI SDK 33.0:

```sh
rustup target add wasm32-wasip1 --toolchain 1.94.1
WASI_SDK_ROOT=/path/to/wasi-sdk-33.0 sh tools/slh-wallet-wasm/build-wasi.sh
```

The artifact is `target/wasm32-wasip1/release/bloch_slh_wallet_wasm.wasm`
(`$CARGO_TARGET_DIR` is honoured). `build-wasi.sh` checks the compiler
identities, maps the build machine's paths to fixed names and fails if the
artifact still contains `/Users/`, `/home/`, the Cargo home or the source
root. The script prints the SHA-256, which is what `browser/slh-core.js` in
postern-wallet pins.

## Tests

```sh
cargo test -p bloch-slh-wallet-wasm
cargo test -p bloch-pos-node --bin bloch-pos slh_wallet_module_tests
```

`SLH_WASM_VECTORS=<file> cargo test -p bloch-slh-wallet-wasm wasm_generated`
judges accounts, signatures and transfers produced by the COMPILED module
(postern-wallet `tests/slh-core.test.mjs` writes the file) with the node's
decoder, fee rule, signing root and spend verifier.
