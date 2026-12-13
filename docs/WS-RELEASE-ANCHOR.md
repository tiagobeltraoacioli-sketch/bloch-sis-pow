# Release-baked weak-subjectivity checkpoint

Node release A onward builds `bloch-pos` with the cargo feature
`ws-release-anchor` (the canonical `deploy/pos-release/Dockerfile` enables it
and checks the `+ws-release-anchor` marker in `--version`). Such a binary
carries one finalized checkpoint of the mainnet chain, compiled from
`crates/bloch-pos-node/src/ws_release_anchor.rs`. A node with an empty data
directory then boots with no flag and no signature, anchored at that epoch.

## What it is and what it trusts

- The constant `RELEASE_ANCHOR_HEX` is the hex of the 154 canonical checkpoint
  bytes (`ws.rs` `canonical_serialize`): mainnet network id `1228832244`,
  genesis `9953da73…e415`, epoch E, the boundary block (last canonical block
  strictly before slot `32·E`), that block's header `state_root`, a zero
  validator-set root, `issued_at`, and the reserved signer-set id
  `u32::MAX − 1` (4294967294). That id can never be signed or combined into an
  envelope.
- Its trust is the release binary's trust. The file is a `.rs` file inside the
  binary's source digest, so the `source-digest` printed by `--version` (and
  checked by the qualification kit) binds the anchor too.
- It never moves a running node. A node with its own finality cross-checks the
  anchor: a contradiction prints the `WS_CONFLICT` alarm and the anchor is not
  adopted. A node without finality (empty data dir) treats it as a hard
  anchor: when its own finality reaches epoch E and disagrees, or when it
  validates the anchor block with another state root, it exits 78. The anchor
  does not steer fork choice; a wrong anchor can only stop a node, never make
  it follow a branch it would not follow otherwise.
- The window is unchanged. A fresh node accepts the anchor only while
  `wall_epoch − E < 2016`. Past that, it refuses with
  `ERR_WS_REQUIRE_CHECKPOINT`, as today.

The same feature also turns on two node-local rules:

- **Restart during a checkpoint sync** (agent 181's finding): a node whose own
  finality is older than the window but behind a fresh stored anchor resumes
  under that anchor as a hard anchor instead of halting with
  `ERR_WS_STALE recovery halted`.
- **Same-fact rule**: a signed checkpoint and the release checkpoint naming
  the same block and state at one epoch are one fact, not an equivocation (so
  the owner's signed epoch-7168 bridge and a release that bakes 7168 coexist).

The unsigned operator inputs (`--checkpoint-sync-url`,
`--ws-trusted-checkpoint`, `--ws-trusted-root`) are a separate prototype
feature, `ws-auto-checkpoint`. Release builds refuse them.

## Validity of the baked anchor

| Item | Value |
|---|---|
| Baked epoch E | 10941 (minted 2026-12-13 11:54 UTC, the newest finalized epoch then) |
| Boundary block | slot 350111, `3b6f3f211e9f3e5a60660f71f1fa63910ea4d048958b0094b6a66d1297df30fe` |
| State root | `003a805be6f9f795d8b688ee786832a06acac925ff3af9b2206a305a5d122449` |
| `issued_at` | 1797162894 |
| 154-byte file SHA-256 | `8b6e42f9a39e97e5edfa61d8be1fe1b2d76c3663e4be9f01de1d64b56227f815` |
| ws digest | `e7cd41957033b29169bc247571ebb52e2225c098f7cc67d4b1857568f73ebf7a` |
| Fresh installs refused from | wall epoch E + 2016 = 12957, 2027-01-04 20:43 UTC |

The previous anchor (epoch 8742, minted 2026-11-19) is refused by fresh
installs from wall epoch 10758, 2026-12-11 10:19 UTC.
 A node that has synced
once keeps running on its own finality after that date; only new installs,
and nodes offline for more than 2016 epochs, need a newer anchor.

That is a statement about the window, not about a restart. A node that
already holds the chain is still shown a new anchor: on its first start with
a binary that carries one it compares the anchor with its own chain, in this
order, and then stores it.

1. If it holds the anchor block on its own canonical chain, that block's
   header state root is compared with the baked one. A difference is
   `WS_STATE_CONFLICT` and the node does not start.
2. If its own finality has reached epoch E, its finalized root at E is
   compared with the baked block. A difference prints the `WS_CONFLICT`
   alarm; the anchor is not adopted and the node runs on its own finality.
3. Then the anti-rollback rule. An anchor newer than the stored
   `ws_latest.bin` replaces it (`release-baked checkpoint adopted: epoch <E>
   ...`). One that is not newer is ignored (`... is not newer than stored
   ws_latest (epoch <E>); ignored`, which is also what every later start
   prints). One that names another block at the stored epoch refuses the
   start (`WS_CONFLICT (release-baked checkpoint)`).

A start refused in step 1 or step 3 returns before anything is stored, and
the alarm of step 2 stores nothing either: `ws_latest.bin` is then as it
was, and the previous binary still starts on that data directory (see
Rollback).

## Re-baking at a release freeze (for example 11-05)

Run this on the build machine, from a tree of the release commit. The RPCs are
read-only; every endpoint must report the epoch as finalized and agree on the
boundary block, or the tool refuses.

1. Read the newest finalized epoch from each public RPC:

```
curl -s -X POST http://80.240.16.185:8080 -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getchaininfo","params":[]}'
```
```
curl -s -X POST http://199.247.22.8:8080 -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getchaininfo","params":[]}'
```
```
curl -s -X POST http://139.180.173.231:8080 -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getchaininfo","params":[]}'
```

2. Take the lowest `finalized.epoch` of the three as E and mint (replace
   `<E>`; any `bloch-pos` build of the release line has the subcommand):

```
bloch-pos ws-checkpoint --release-anchor --genesis genesis/mainnet.manifest --rpc 80.240.16.185:8080,199.247.22.8:8080,139.180.173.231:8080 --epoch <E> --out release-anchor-<E>
```

   `--release-anchor` refuses fewer than two distinct `--rpc` endpoints, and
   refuses if they disagree on the boundary slot or roots. It also aborts,
   naming the slot, if any endpoint fails to answer for a slot in the
   boundary scan with anything other than the explicit empty-slot code;
   re-run when the endpoint is healthy. Never mint the anchor you bake with
   `--allow-single-rpc`.

3. The tool prints `RELEASE_ANCHOR_HEX = <hex>`. Put that hex into
   `crates/bloch-pos-node/src/ws_release_anchor.rs` as the value of
   `RELEASE_ANCHOR_HEX`. Commit it with the epoch and block root in the
   message, together with what step 3b asks for and with nothing else. When
   step 3b finds no gate, the hex is the whole commit.

3b. The list of gates the chain was never checked against
   (`GATES_UNARMED_IN_CANONICAL_HISTORY` in
   `crates/bloch-pos-committee/src/hard_forks.rs`) is kept in step with the
   anchor, in the SAME commit as the hex. A build with the new anchor and
   the old list refuses to start (`weak subjectivity configuration: ...`,
   exit 2) as soon as a listed gate is armed at or below E, and the tree
   does not pass its own tests, so the two changes cannot be two commits.

   - Find the listed gates that are armed at or below E: those whose
     constant in `crates/bloch-pos-committee/src/params.rs` is an epoch, not
     `u64::MAX`, and is `<= E`. The test of step 4 names them when one is
     left on the list ("a gate is armed inside anchored history").
   - Remove exactly those from the list, and add a paragraph to the comment
     above it ("Removed under that rule when the anchor was re-baked at
     epoch E: ...") with the epoch each one binds at. A gate armed ABOVE E
     stays on the list: its rule is not part of the anchored history yet.
   - Add the same gates to the list the boot-replay failure message keeps
     for itself (`gates_in_anchored_history` in
     `crates/bloch-pos-node/src/engine.rs`), so that the operator of a node
     that comes back with a log an older build wrote still reads which rule
     applies. That list is message text only.
   - Restate the tests that pin the lists with the new anchor epoch:
     `a_gate_armed_into_anchored_history_is_refused` (`hard_forks.rs`),
     `a_replay_failure_names_a_gate_armed_at_or_below_the_failing_epoch` and
     the tests of `gates_in_anchored_history` (`engine.rs`).
   - Update the documents that name the anchor or the gates: the table
     above, and the flag-day document of each gate that left the list.

   The constants in `params.rs` do not change in this step: a gate keeps
   the epoch it binds at. Three tests hold the rule from its three sides:
   a listed gate armed at or below the anchor
   (`the_compiled_anchor_is_the_hashed_file_and_names_mainnet`), an inert
   gate that is not listed (`every_inert_gate_in_params_is_listed_as_unarmed`),
   and a gate armed above the anchor that is not listed
   (`a_gate_armed_above_the_baked_anchor_is_still_on_the_unarmed_list`).

4. Check the file before building:

```
cargo test --locked -p bloch-pos-node --bin bloch-pos --features ws-release-anchor -- the_compiled_anchor_is_the_hashed_file_and_names_mainnet release_anchor
```

5. Build the release with the canonical container (the source digest moves,
   because the anchor is inside it) on two hosts and compare byte for byte,
   as for any release.

6. Boot test (no flags, empty data dir, no peers, loopback only): the log
   must show `release-baked checkpoint adopted: epoch <E>` and
   `weak subjectivity: anchored at epoch <E> (…), WITHOUT own finality`. A
   restart on the same data dir must show `… is not newer than stored
   ws_latest (epoch <E>); ignored` and anchor at E again.

   Use an optimized build (`--release`) for this step. A debug build spends
   about 13 minutes building the genesis state of the mainnet manifest
   before it reaches the weak-subjectivity lines; an optimized one about a
   minute and a half. "No flags" means no weak-subjectivity flag and no
   `--peers`: the mainnet manifest still needs `--genesis` and the
   `--carryover` snapshot, and `--rpc-port off` keeps the mesh listener on
   127.0.0.1 the only socket. An empty node also prints `checkpoint epoch
   <E> state root has no local canonical block evidence yet; it is not
   locally validated`, as it must: this step shows that the anchor decodes,
   names this network and is stored. It shows nothing about the two roots.

7. Qualification: boot a node that holds a mainnet chain copy past E with the
   release binary. It must not print `WS_CONFLICT` or `WS_STATE_CONFLICT`.
   This is the only check that compares the baked state root with a block
   the node validated itself.

   The absence of those two words proves nothing by itself: it is also what
   the log shows when nothing was compared. The state root is compared only
   if the node holds the anchor block on its own canonical chain, and the
   block root only if the node's own finality has reached E. A chain copy
   taken before the anchor's epoch was finalized can give neither. The step
   has passed when the log holds all three of these:

   1. NO line `checkpoint epoch <E> state root has no local canonical block
      evidence yet`. Its absence is the proof that the state root was
      compared.
   2. `weak subjectivity: anchored at epoch <E> (…), with own finality`, and
      a finalized epoch at or above E in the line boot replay prints
      (`replayed N blocks: head slot …, justified e…, finalized e…`). That is
      the proof that the block root was compared.
   3. `release-baked checkpoint adopted: epoch <E> block <root>` (on a
      second start of the same data dir: `… is not newer than stored
      ws_latest (epoch <E>); ignored`), and neither `WS_CONFLICT` nor
      `WS_STATE_CONFLICT`.

   If the line of point 1 is present, or the finalized epoch is below E,
   the run says nothing about the bytes: repeat it on a chain copy that
   reaches past the anchor.

Anyone with a synced node can re-derive the same bytes. A single endpoint is
refused by default; `--allow-single-rpc` is the explicit override for this
check, where the release notes are the second witness:

```
bloch-pos ws-checkpoint --release-anchor --allow-single-rpc --genesis genesis/mainnet.manifest --rpc <their-node>:8080 --epoch <E> --issued-at <issued_at from the release notes> --out check-<E>
```

## Cadence

The anchor ages. Fresh installs of a release work for 2016 epochs (22.4 days)
after its baked epoch. Keeping fresh installs possible therefore needs a
release (or an anchor-only point release: one changed `.rs` file, a new
source digest and a new signing target) at least every ~3 weeks, or the
signed-checkpoint path (`docs/WS-CHECKPOINT-OWNER-RUNBOOK.md`) as a fallback.
Running nodes never need either to keep running. (A node that is restarted
into a binary with a newer anchor compares it with its own chain and stores
it: see "Validity of the baked anchor".)

## Rollback

A data dir that stored a release anchor in `ws_latest.bin` still boots on
fa980367: that binary reads `ws_latest.bin` without looking at the signer-set
id (test `a_stored_release_anchor_boots_a_default_build`). One difference
after a rollback: fa980367 has no same-fact rule, so supplying a signed
envelope for exactly the stored release epoch is refused there as
`WS_CONFLICT`; use a signed envelope of a newer epoch instead.
