<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Epoch lockup: `EPOCH_LOCKUP_ACTIVATION_EPOCH`

Status: **implemented, shipped INERT** (`u64::MAX`). Nothing described here
is in force on any network until a release arms the gate.

Code: `crates/bloch-pos-committee/src/lockup.rs` (the rule),
`params::EPOCH_LOCKUP_ACTIVATION_EPOCH` (the gate). This file, the constant
and its tests land in the same commit.

## 1. The decision

Owner decision, 2026-12-03. Two classes of coins on the Genesis-4 mainnet
may not be spent before a fixed epoch (a cliff: nothing before it, all of it
from it on). The second class lists two keys:

| Class | What it covers | Unlock epoch | Unlock time (UTC) |
|---|---|---|---|
| Legacy | Every output Genesis-4 opened with from the Genesis-3 terminal snapshot (`carryover.tsv.gz`: 452,726 outpoints, 18,146,400,000 BLCH at genesis) that is still unspent when the gate binds | 32,850 | 2027-08-13 21:31:19 |
| Listed key | Every output owned by key hash `dedb18711a1383fa11cd43624c4ee5653ef688b1` (`bloch1qdedb18711a1383fa11cd43624c4ee5653ef688b132218c79`), a team allocation of 500,000,000 BLCH | 65,790 | 2028-08-13 21:31:19 |
| Listed key | Every output owned by key hash `21431f0b5eaa0a0ac7ed19ffcbaccdac15796072` (`bloch1q21431f0b5eaa0a0ac7ed19ffcbaccdac15796072299aece0`), a wallet of the founder, listed at the founder's own request; 8,219,999,998.99997833 BLCH in 40 outputs at slot 323,202 | 32,850 | 2027-08-13 21:31:19 |

Both cliffs are counted from Genesis-4 epoch 0 (2026-08-13 21:31:19.962 UTC,
`genesis_time_ms` 1786656679962): 365 days and 731 days, at 90 epochs a day.

**Why the legacy class.** Genesis-4 restarted the chain from block 1 and
carried the Genesis-3 balances over multiplied by 100/21 (about 4.76 times).
The twelve-month cliff is the counterpart of that multiplication. It has no
exception: it binds every legacy holder, the founder (the largest Genesis-3
miner, and the largest legacy holder) included.

**Why the founder wallet.** The legacy class is a list of outpoints, and the
outputs of this wallet were created on Genesis-4: none of them is on the
list. The founder asked for it to be held to the same cliff as the legacy
coins, so it is listed by key, with the same unlock epoch.

No other network has a schedule. Devnets and test networks are untouched,
armed or not.

## 2. The rule

In a block of epoch `e`, with the gate active at `e`, an input is refused
when the output it spends is

- one of the legacy outpoints and `e < 32,850`, or
- owned by a listed key (either output form: the 20-byte hash followed by
  12 zero bytes, or the full 32-byte hash) and `e` is below that key's
  unlock epoch: 65,790 for the team allocation, 32,850 for the founder
  wallet.

The refusal is `LockedInput` in each class's own reject type, and the block
carrying the transaction is invalid. Every transaction class that consumes
an output asks, once per input:

| Class | Why it must ask |
|---|---|
| Transfer (both formats) | The direct spend |
| Funded validator deposit, funded delegation | Bonded value returns as a new, unlocked output |
| L2 deposit | Moves the value to the L2, from where it withdraws to a new output |
| L2 data availability, L2 withdrawal claim | The fee input's change is a new, unlocked output |
| Rescue reveal | Sweeps every output of a key into one new output |

A class left out would be a way around the cliff. Each has a test that fails
when its check is removed.

Nothing else changes. A locked output stays in the committed set with the
same leaf bytes and the same owner; the state root, every wire format and
every cache are identical with and without the rule. Receiving is never
refused. From its unlock epoch the output is an ordinary output.

## 3. What the rule does not do

- **It does not follow value.** The legacy class is a list of outpoints, not
  of holders. An output spent before the gate binds is gone, and what it
  paid is a new output outside the list. Whoever moves legacy coins before
  the activation epoch is not locked afterwards. This is inherent to a lock
  adopted after the coins were issued liquid, and it is why the activation
  epoch, and when it becomes public, matter.
- **It does not lock a legacy holder's other coins.** Anything a legacy
  holder received after genesis (rewards, payments, change) is spendable.
- **A listed key is the opposite:** everything that key owns is locked,
  whenever it was received. Coins sent to a listed address before its unlock
  epoch are locked with the rest, and nothing can be paid out of it in the
  meantime: no transfer, no stake, no L2 deposit, no fee.
- **Locked coins cannot be staked.** A funded deposit or delegation funded
  by a locked output is refused. Stake already bonded is not affected.
- **It is not a general time lock.** No transaction creates a locked output.
  The classes are constants and change only by another flag day.

## 4. The legacy outpoint set

The legacy class is membership in a set of 452,726 outpoints, too large for
a constant. `lockup.rs` pins its size and digest (SHA3-256 over the sorted
`txid || vout` keys), and a process installs the set once, from the
carryover snapshot it already checks against the genesis manifest
(`Manifest::install_epoch_lockup`). The install accepts exactly the pinned
set, so the rule stays a function of constants.

**Fail closed.** With the gate active, the legacy cliff not yet reached and
no set installed, every input in carried form is refused. Such a process
rejects blocks its peers accept and stops following the chain, visibly; the
alternative would be a process that accepts spends its peers reject.

Every process that applies mainnet blocks through the transition must
install the set:

- the node (`bloch-pos`), at boot, armed or not; it refuses to start when
  the gate is armed and the install fails;
- the indexer (`tools/bloch-indexer`, `opening_ledger`), same check;
- any other replay tool: without the install it halts at the first block
  with a carried-form spend once the gate binds.

`crates/bloch-pos-node/tests/epoch_lockup_mainnet.rs` recomputes the pinned
size and digest from `carryover.tsv.gz` and `genesis/mainnet.manifest`
through the node's own ingestion, and checks that no genesis allocation is
caught by either class.

## 5. Node behaviour

- **Mempool door** (`engine/admission.rs`, `locked_input_refusal`): a
  transaction with a locked input at the wall epoch is refused before any
  signature is verified, as retryable (`StateDependent`). Policy that fronts
  the consensus rule; consensus decides.
- **Block building** (`candidate_is_backed`): a pending entry with a locked
  input at the epoch of the block being built is not selected. This covers
  entries admitted before the gate bound, which would otherwise cost each
  proposer one probe transition apiece at the activation boundary.
- **RPC** (`rpc/consensus_gates.rs`): `getchaininfo.epoch_lockup` reports
  the gate and the schedule (`activation_epoch`, `active`, `legacy`,
  `scripts`). In a binary whose gate is armed, each output row of
  `gettxout` and `getutxos` that the schedule names gains
  `lockup: {unlock_epoch, locked}`. With the gate inert no row changes.
- **Wallets** must leave locked outputs out of coin selection, using that
  member. A wallet that does not will build transactions the node refuses.
  This is a wallet release, and it must precede the activation epoch.

## 6. Arming it

The rule only narrows what is valid, so a node that does not carry it still
accepts every block the upgraded network produces. The risk is on the other
side: a block from a proposer that does not carry it, containing a locked
spend, is refused by every upgraded node. Arming is therefore safe once the
block producers that matter run the armed binary before the activation
epoch; it is not something to do with a fleet half migrated.

Blocks already on the chain were never checked against the rule and spend
what it forbids. **The gate must be armed at a future epoch only.** There is
no runtime override.

Checklist for the release that arms it:

1. Choose the activation epoch with the usual flag-day margin after the last
   node is upgraded. It must be below 32,850 (compile-time assertion).
2. Set `params::EPOCH_LOCKUP_ACTIVATION_EPOCH`. The tests that pin the inert
   value then fail by design and take the armed expectations:
   `lockup::tests::the_shipped_gate_is_inert`,
   `hard_forks::GATES_UNARMED_IN_CANONICAL_HISTORY`,
   `engine::epoch_lockup_door_tests::the_shipped_door_refuses_nothing`,
   the last block of `tests/epoch_lockup_mainnet.rs`, and
   `rpc::tests::the_epoch_lockup_is_reported_and_changes_no_output_row_while_inert`.
3. Mixed-fleet rehearsal across the activation epoch on a devnet built with
   a test schedule (the mainnet schedule applies to mainnet only).
4. Release the wallet that skips locked outputs first.
5. Rebuild the indexer from the same commit.
6. Publish the schedule (this file is the technical reference).

This reverses two positions the repository states elsewhere, which is why it
is an explicit owner decision and not part of a scheduled hard fork: that
every output is liquid from slot 0 (`GenesisAllocation` in
`crates/bloch-pos-node/src/genesis.rs`, tokenomics §8.2), and that a release
changes nothing about how users transfer (`hard_forks.rs`, owner scope of
2026-10-20). Both texts are amended in the commit that adds this file.

## 7. Lattice emergency

A rescue reveal must sweep every output of a key, and is refused while any
of them is locked. A key that holds a locked output cannot be rescued before
that output unlocks. Its outputs cannot be spent in the meantime either (the
emergency freezes lattice-key spends), so nothing is exposed, but
`LATTICE_EMERGENCY_ACTIVATION_EPOCH` must not be armed while a lockup is in
force without revisiting this interaction.

## 8. Tests

| Where | What |
|---|---|
| `bloch-pos-committee` `lockup::tests` | The rule, both classes, cliff boundaries, the install, fail closed, the shipped schedule and dates |
| `transition/epoch_lockup_tests.rs` | Transfer formats, the block verdict, legacy outpoint versus what it pays, the mainnet schedule read through the state |
| `transition/funded/tests.rs`, `funded_delegation/tests.rs`, `pq_migration/tests.rs`, `epoch_lockup_l2_tests.rs` | One test per remaining transaction class: refused under the gate, admitted below it and from the cliff, state untouched on refusal |
| `bloch-pos-node` `tests/epoch_lockup_mainnet.rs` | The pinned set against the shipped files; boot check |
| `bloch-pos-node` `engine/epoch_lockup_door_tests.rs`, `rpc/consensus_gates.rs` | Mempool door and RPC projection, armed and inert |
