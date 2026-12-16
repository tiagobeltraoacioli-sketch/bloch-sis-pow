<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Flag day at epoch 10400 (2026-12-07): seed look-ahead, transaction-count bound, network-bound static signatures

Status: **constants armed on a branch, nothing released, nothing deployed.**
First armed at epoch 10010 by owner decision of 2026-11-25; **postponed to
epoch 10400 by owner decision of 2026-11-26** (§1.2), written at mainnet epoch
9384. The epoch is armed in the commit that carries this file, on
`codex/pq-review-fixes-20261125-armed-e10400`. The same work with every gate
still inert is `codex/pq-review-fixes-20261125`; merge that one if the flag day
is postponed again and no epoch is named.

> **The constant, the tripwire and this file land in the SAME commit**
> (`docs/RELANCA-G4-DIAS-DE-BANDEIRA.md` §0). They do. What that commit does
> NOT contain is the tag-time table in §7: it is filled when the release is
> tagged, and a tag without it is not an armed release.

This file is a sibling of `docs/RELANCA-G4-DIAS-DE-BANDEIRA.md`, which is the
operational runbook for arming `ANCESTRY_SEED_ACTIVATION_EPOCH`. Its §2
(choosing E\*), §3 (the predicate on every node), §4 (verification after the
boundary), §5 (disarming) and §6 (the silently parked node) are the method
followed here and are not repeated. They do not apply word for word: that
runbook was written for 64 nodes, the binary `bloch-pos-e1400`, ports
16400 + index and line numbers of `relanca/e1400`; it pairs the seed gate with
`LEAK_RECOVERY_ACTIVATION_EPOCH`, which was armed separately at 2880; and its
formula rounds E\* up to the next hundred where this one rounds to the next
ten. Read its commands as templates and take hosts, ports and the binary name
from the current fleet.

---

## 1. The epoch

```
genesis_time          = unix 1786656679   (2026-08-13 21:31:19 UTC)
epoch length          = 32 slots x 30 s = 960 s; 90 epochs a day
written at            = unix 1795665688   (2026-11-26 04:01:28 UTC), epoch 9384
                        (wall epoch 9384.38; getchaininfo on
                        199.247.22.8:8080 at that instant: epoch 9384,
                        slot 300298, wall_slot 300300, finalized e9382)
E*                    = 10400              (owner decision 2026-11-26)
epoch_start_utc(E*)   = 1786656679 + 960 x 10400 = 1796640679
                      = 2026-12-07 10:51:19 UTC (2026-12-07 07:51:19 BRT)
first slot of E*      = 332800
lead at writing       = 1015.6 epochs (11 d 6 h 50 min)
```

The epoch number is binding. Clock times are estimates.

`params::FLAG_DAY_E10400` names the epoch. Each of the three gates below
carries the literal `10_400` in its own declaration (the tools that read
`params.rs` need a value there), with a compile-time assertion that keeps it
equal to `FLAG_DAY_E10400`.

### 1.1 The rollout term, measured

Sibling runbook §2.2 asks for `E* - epoch_at_cut >= 2 x (R + S + D)`, with
S = 90 (the soak), D = 180 (the 48 hours before E\*) and R the rollout in
epochs. "Cut" is the moment the armed build is cut for rollout; the public
tag of §5 comes later, after the predicate.

R was measured in the fleet migration to the audited release 4d1217c2
(2026-11-24 to 2026-11-26), not estimated:

```
replay / sync of the full log, per validator      ~5820 s
restart to first attestation, per validator       ~7300 to ~7470 s
wave bound                                        1 unit per host at a time
largest host                                      14 units
14 waves x 7300..7470 s                           = 106..109 epochs (no gap between waves)
R adopted, with per-wave checks and gaps          ~140..150 epochs
2 x (R + 90 + 180)                                = 820..840 epochs
cut no later than                                 E* - 840 = epoch 9560
                                                  = 2026-11-28 02:51:19 UTC
                                                  (E* - 820 = epoch 9580,
                                                  2026-11-28 08:11:19 UTC)
lead from writing to that cut                     175.6 epochs (~1 d 23 h)
```

The 106..109 line is the floor the restart time alone gives; the adopted R
adds the per-wave verification of sibling runbook §3 and the gaps between
waves that the migration actually had. Use the larger figure: the deadline
is **epoch 9560**. The local state cache is bound to the build digest, so every
node replays in full on upgrade; that is why R is dominated by the replay.
**If the armed build cannot be cut by epoch 9560, postpone again (§6) rather
than compress the soak or the 48 hours.**

### 1.2 Why this is not epoch 10010

The flag day was first armed at epoch 10010 (2026-12-03 02:51:19 UTC) by owner
decision of 2026-11-25, written at epoch 9373, on
`codex/pq-review-fixes-20261125-armed-e10010` (dfd98d5a, never released or
deployed). With the measured R of §1.1, 10010 needs the armed build cut no
later than epoch 9170 to 9190, already past when it was armed; it failed the
rule of §1.1. The owner postponed it to 10400 on 2026-11-26. No block exists
at or past 10010 and no binary armed at 10010 was distributed, so this is a
postponement before E\*, not a rollback (§6).

## 2. What is armed

| Gate | Review item | Rule from E\* |
| --- | --- | --- |
| `ANCESTRY_SEED_ACTIVATION_EPOCH` | B4 | The committee and proposer seed of epoch `E` is the RANDAO mix at the close of `E - 2` instead of `E - 1` (`committees::MIN_SEED_LOOKAHEAD_EPOCHS = 1`). |
| `STAKING_TX_METERING_ACTIVATION_EPOCH` | B5 | A block may carry at most `MAX_TRANSACTIONS_PER_BLOCK` (4,096) transactions. The capacity metering of staking transactions has been in force since `WITHDRAWAL_ACTIVATION_EPOCH` (2,884), so this adds only the count bound. |
| `STATIC_KEY_NETWORK_BINDING_ACTIVATION_EPOCH` | B2 | A validator signing with its static key (no KES key registered) signs `kes::static_message`: the consensus root bound to the network domain and the validator index. KES signatures are unchanged. |

Nothing else changes. In particular: transfers, deposits, withdrawals, fees,
wallet signing, the wire format of every transaction, and every KES signature.

### 2.1 What each one does NOT do

- **Seed look-ahead** does not remove the last-revealer bias. The trailing
  proposers of epoch `E` stop influencing `E + 1` and still influence `E + 2`
  by one bit per withheld slot. It also makes the duty schedule public two
  epochs ahead instead of one (`committees.rs`, on the constant).
- **The count bound** charges no fee and makes no staking message pay.
- **Network binding** does not make KES mandatory. The static-key fallback
  after KES binds stays (a validator that never registered still signs), so
  the liveness property of review F-2 is kept.

## 3. Who must do what, and by when

Every item is a precondition of the tag, not of E\*. Before E\* the armed
binary behaves exactly as the inert one, so rolling early is free and rolling
late splits the chain (`RELANCA-G4-DIAS-DE-BANDEIRA.md` §3, item 0).

| Who | What | Why |
| --- | --- | --- |
| Every validator and every observer | Run the armed binary before E\*. | All three rules change which blocks or signatures are valid. A node on the old binary at E\* follows a different chain, and with the seed rule it parks silently (§6 of the sibling runbook). |
| Operators of validators that sign with the static key | Run the armed binary before E\*, or their proposals and votes stop verifying at E\*. | Their static key must sign the bound message from E\*. While KES has not bound on mainnet (§3.1) that is **every** validator, registered or not. |
| Operators of `tools/bloch-indexer` | Rebuild from this tree before E\*. | It replays through the linked transition: a build from this tree is correct across the gate, an older one stops at the first block of epoch 10400. |
| Users of `tools/participation/participation.py` | Use the version in this tree. | Older copies partition every epoch with the mix of E - 1; from 10400 they would report mass missed duties that did not happen. |
| Maintainers of every verifier outside this release that checks validator duty signatures (§3.2) | Rebuild against this release, or carry `kes::static_message`, before E\*. | `kes::verify_validator` is the one definition inside this repository; a build of it from an older commit verifies static signatures over the bare root and, from E\*, verifies none. With the measured KES share (§3.1) that is not a minority of votes: it is all of them. |
| Wallets, exchanges, pools | Nothing. | No transaction rule they sign under changes. |

### 3.1 The registered KES share, measured

`getkes` on mainnet, read-only:

```
epoch 9377 (2026-11-26)   registered_stake_bps 1743   (17.43%)
epoch 9384 (2026-11-26 04:01 UTC, 199.247.22.8:8080)
                          registered_stake_bps 1744, min_registered_stake_bps 9000,
                          enforced_from null, registration_open true
```

The mitigation an earlier version of this file relied on, "at least 90% of
stake on KES at the bind, so a verifier that drops static-key votes still sees
two thirds", **does not hold**. About 82.6% of stake has no KES key, and
because `enforced_from` is null KES has not bound at all: every validator,
registered or not, signs its duties with the static key
(`kes::SigningMode::Static` before the bind). At E\* the whole fleet's
proposals and votes move to `kes::static_message`. A verifier without that
rule stops verifying effectively every duty signature at E\*, not a slice of
them. Re-read the share at the cut and record it in §7.

### 3.2 External verifiers, inventory of 2026-11-26

Every item below calls `kes::verify_validator` (or a copy of its static-key
branch) from an older commit that has no `static_message`. Each must be
rebuilt against this release, and deployed where it is deployed, before E\*:

| Verifier | Built from | State |
| --- | --- | --- |
| L2 follower, settler, attestor and replica (`bloch-l2-evm`) | native L1 crates at 906336fd | deployed on the L2 hosts |
| Bridge signers' pinned L1 follower | 78d4921c | deployed with the signers |
| `bloch-light-client` SP1 guests (step and release programs) | branches on 78d4921c | not deployed |
| `tools/bloch-indexer` (this repository) | deployed builds from older commits | rebuild from this tree |
| `bloch-finality-verify` (`crates/bloch-finality-cert`, this repository) | distributed builds from older commits | rebuild from this tree |

The explorer, the wallet, the DEX and the SDK do not verify duty signatures:
they trust an RPC node, so they follow whatever the node they query follows
and need no change of their own. The commits in the second column were
collected from those repositories on 2026-11-26 and were not re-derived by
the commit that carries this file; confirm each at the cut and record the
rebuilt commits in §7.

## 4. What was verified, and what was not

Verified, on `aarch64`, debug builds, 2026-11-25, **with the gates at 10010**
(the evidence is about the rules; the epoch only moves their boundary, and the
suites must be re-run at 10400 on this commit, which is recorded outside this
file, in the release record):

- The full `bloch-pos-committee`, `bloch-pos-node` and `bloch-finality-cert`
  suites pass with the three gates at 10010.
- `flag-day-e10400-rehearsal` (then `flag-day-e10010-rehearsal`; a
  qualification feature, never shipped) puts the
  three gates at epoch 2.
  `the_attester_and_the_judge_agree_on_both_sides_of_the_flag_day` grows one
  chain through epoch 6 in that build. The head advances in every epoch, so
  the producer and the real transition agree on the proposer draw under the
  look-ahead seed and on the network-bound static signature; and at every
  epoch, once that epoch is fully produced, the seed a validator attests under
  equals the seed its peers judge it against, in that one engine and on its
  own branch. That is the agreement the pre-flag-day test says must be
  re-derived once the gate is armed. It says nothing about the count bound
  (the test's mempool is empty, so 4,096 is never approached), about a second
  node, or about the moment a head is still in the previous epoch.
- The whole `bloch-pos-node` suite was also run in that build. It passes
  except `ws_boot::tests::the_compiled_anchor_is_the_hashed_file_and_names_mainnet`,
  which fails by design there: gates at epoch 2 sit below the release anchor
  (8742) and `check_gates_above_anchored_history` refuses them.
- The committee tests of `kes::static_message` cover the cross-network replay
  on both sides of the gate.

A limit of that qualification build, stated so it is not read as a pass: the
`bloch-pos-committee` suite does NOT pass in it (90 unit tests, 2 and 5 in two
integration files). Its fixtures sign proposals and votes by hand over the bare
root and most build states that name no network domain, so from epoch 2 the
rule refuses them (`BadSignature`). Five were read and all five were that; the
rest were not triaged one by one. The committee suite is therefore evidence
for the shipped epochs only, and the node suite is the evidence for the
crossing.

NOT verified, and required by the sibling runbook before the tag:

1. **The two-node devnet rehearsal with a control** (§3 item 7 there): a log
   produced under the OLD rule, replayed in full by the armed binary, crossing
   E\* without a fork, beside the same devnet with the constants inert. The
   in-process test above crosses the boundary in one engine; it is not two
   nodes and it does not replay an old log.
2. **The predicate on every node** (§3 items 1 to 6 there): identical input,
   identical binary in the process, replay finished everywhere, identical
   `state_root` at one sampled height, no boundary vote drops, a 90-epoch soak.
3. **Re-read the registered KES share at the cut** (§3.1 has the 2026-11-26
   reading; it is a precondition input, not a check that can pass).
4. **External verifiers rebuilt** (§3.2). The inventory exists; none of them
   has been rebuilt against this release.
5. **x86_64.** The 2026-11-25 runs were on aarch64; every fleet host is
   x86_64 (verified 2026-11-26).

## 5. Order of operations

1. Review and merge the inert branch. It is safe on its own.
2. Run the devnet rehearsal with control (§4 item 1) on the armed branch.
3. Build the armed release. Distribute it. Bring it up on the fleet.
4. Check the predicate (§4 item 2) no later than E\* - 180 (epoch 10220,
   2026-12-05 10:51 UTC). Its 90-epoch soak has to end by then, so the fleet
   must be on the armed binary by E\* - 270 (epoch 10130, 2026-12-04
   10:51 UTC). The cut of step 3 is bounded earlier still by §1.1: epoch 9560.
5. Only then publish the public tag, with §7 filled in. The lead the formula
   of §1.1 constrains is the earlier moment the armed build was cut, not this
   one.
6. After E\*: the checks of the sibling runbook §4, from the first boundary at
   or past E\*.

If the predicate fails at E\* - 180, the two honest options are the ones the
sibling runbook gives: proceed only when the missing node's cause is known,
local and unrelated to the fold and the ready nodes hold more than two thirds
of stake; otherwise postpone.

## 6. Postponing, and why there is no rollback

Postponing is one commit, not one line. The epoch is written in:

- `params.rs`: `FLAG_DAY_E10400` and the literal in each of the three gate
  declarations (the compile-time assertions fail if they disagree);
- the tripwires `the_replay_compatibility_gates_are_inert_until_armed`,
  `staking_tx_metering_gate_is_inert`,
  `static_key_network_binding_gate_is_inert` (`kes.rs`), and the neighbouring
  boundary tests in `transition.rs` that use 10_397 to 10_401;
- `hard_forks::tests::a_gate_armed_into_anchored_history_is_refused`;
- the node tests `a_replay_failure_names_a_gate_armed_at_or_below_the_failing_epoch`
  and `the_block_admission_authority_is_the_static_key_hash_while_unarmed`;
- `scripts/lifecycle_devnet_soak_lib.py` (the pinned value) and
  `tools/participation/participation.py` (`ANCESTRY_SEED_ACTIVATION_EPOCH`);
- the name: `FLAG_DAY_E10400`, `FLAG_DAY_E10400_REHEARSAL`, the feature
  `flag-day-e10400-rehearsal` (both `Cargo.toml` files, `build.rs`, the
  rehearsal version string) and the path of this file;
- prose in `schedule.rs`, `params.rs`, `docs/VALIDATOR-OPENING.md` and this
  file.

`git grep -n -i "e10400\|10400\|10_400\|10_399\|10399\|10_398\|10398"` finds
them (ignore hexadecimal test vectors). The postponement from 10010 to 10400
(§1.2) was done this way, in one commit. Roll that binary before E\*. A
postponed epoch must again be strictly in the future and after the rollout,
and the cut deadline of §1.1 must be recomputed from it.

Once one block exists at or past E\*, the fold that produced it is consensus
history. Raising the constant afterwards is itself a consensus change with its
own rollout, and it orphans every block past E\*. Problems after E\* are fixed
forward.

The release anchor must not be re-baked at or past epoch 10400 while these
gates are still listed in `GATES_UNARMED_IN_CANONICAL_HISTORY`
(`check_gates_above_anchored_history` refuses it). Remove them from that list
in the commit that re-bakes the anchor above them.

Done on 2026-12-13: the anchor was re-baked at epoch 10941 and the three gates
left the list in that commit (`docs/WS-RELEASE-ANCHOR.md`).

## 7. Fill in at the tag, BEFORE tagging

| field | value |
| --- | --- |
| `FLAG_DAY_E10400` | 10400 |
| `utc(E*)` | 2026-12-07 10:51:19 UTC |
| cut deadline from §1.1, and the R it used | epoch 9560, R = 150 (measured 2026-11-24/26) |
| epoch at which the armed build was cut for rollout | |
| `E* - that epoch` (at least `2 x (R + S + D)`, §1.1) | |
| wall epoch at the instant of the public `git tag` | |
| `t_replay` re-measured, host and date | |
| registered KES share of effective stake, epoch and source | |
| external verifiers confirmed to carry `kes::static_message` | |
| devnet rehearsal with control: commit, result | |
| release tag | |
| sha256 of the binary | |
| sha256 of the block log installed on the fleet | |
| height / `state_root` after replay (equal on every node) | |
| number of distinct views in the sweep of sibling runbook §4.3 (must be 1) | |
| commit carrying constant + tripwires + this file | |
