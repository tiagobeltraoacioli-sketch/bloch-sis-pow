#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# REHEARSAL BUILD ONLY - NEVER RELEASE.
#
# Builds the node (`bloch-pos`) and the suite-0x0003 rehearsal tool
# (`hf3_rehearsal_tool`) for the wallet end-to-end devnet (run-e2e.py) from a
# snapshot of this repository's COMMITTED tree, with the activation gates
# rescheduled to small epochs (slh-vault-gates.conf): HF3 at epoch 8, the
# three epoch-10400 flag-day gates at epoch 16. The repository itself is only
# read (`git archive`); every edit and every build artefact stays under the
# output directory.
#
#   build-rehearsal-node.sh OUT_DIR            snapshot (if OUT_DIR/src is absent) + arm + build
#   FRESH=1 build-rehearsal-node.sh OUT_DIR    delete OUT_DIR/src first
#
# Env: REV (commit to snapshot, default HEAD), JOBS (default 8).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd -P)"
: "${1:?usage: build-rehearsal-node.sh OUT_DIR}"
mkdir -p "$1"
E="$(cd "$1" && pwd -P)"
WT="$(cd "$HERE/../../.." && pwd -P)"
REV=${REV:-HEAD}
JOBS=${JOBS:-8}
CONF=$HERE/slh-vault-gates.conf
export PATH=$HOME/.cargo/bin:/usr/bin:/bin:/usr/sbin:/sbin
log() { echo "== $* ($(date -u +%FT%TZ))"; }

mkdir -p "$E/build" "$E/bin" "$E/evidence/pristine" "$E/target"
if [ "${FRESH:-0}" = 1 ]; then rm -rf "$E/src"; fi
if [ ! -d "$E/src" ]; then
  log "snapshot $WT @ $REV"
  mkdir -p "$E/src"
  git -C "$WT" rev-parse "$REV" > "$E/evidence/SNAPSHOT_HEAD"
  git -C "$WT" archive "$REV" | tar -x -C "$E/src"
  cp "$E/src/crates/bloch-pos-committee/src/params.rs" "$E/evidence/pristine/params.rs"
  cp "$E/src/crates/bloch-pos-committee/src/hard_forks.rs" "$E/evidence/pristine/hard_forks.rs"
  log "arm the copy (past flag days -> 0 / 2; HF1 4, own-target 5, HF2 6, HF3 8, e8620 group 10, e10400 group 16)"
  /usr/bin/python3 -I "$E/src/scripts/hf-rehearsal/arm.py" "$E/src" \
    --hf1 4 --hf2 6 --hf3 8 --past-gate 2 --only-listed \
    --conf "$CONF" --report "$E/build/arming.json" | tee "$E/build/arming.log"
else
  log "src/ exists: reusing the armed copy (FRESH=1 to snapshot again)"
fi
echo "QUALIFICATION / REHEARSAL ONLY - NEVER RELEASE. Gates rescheduled for a private loopback network (see tools/slh-wallet-wasm/e2e/slh-vault-gates.conf)." > "$E/NEVER-RELEASE"

# The armed copy must differ from the snapshot only in the two gate files.
( cd "$E" && diff -u evidence/pristine/params.rs src/crates/bloch-pos-committee/src/params.rs > evidence/params.rs.diff || true
  diff -u evidence/pristine/hard_forks.rs src/crates/bloch-pos-committee/src/hard_forks.rs > evidence/hard_forks.rs.diff || true )
grep -q 'pub const HF3_SLH_SUITE_EPOCH: u64 = 8;' "$E/src/crates/bloch-pos-committee/src/params.rs" \
  || { echo "build.sh: the copy is not armed at HF3 = 8" >&2; exit 2; }
grep -q 'pub const FLAG_DAY_E10400_REHEARSAL: u64 = 16;' "$E/src/crates/bloch-pos-committee/src/params.rs" \
  || { echo "build.sh: the copy is not armed at F = 16" >&2; exit 2; }

# Release profile (opt-level 3, overflow-checks on, as shipped) with LTO off
# and 16 codegen units: the shipped profile's fat LTO only costs build time
# here and changes no rule. Every node of the private network runs this binary.
log "cargo build (release profile, LTO off, -j $JOBS, offline, locked)"
( cd "$E/src" && \
  BLOCH_BUILD_COMMIT=slhvault-e2e-rehearsal \
  CARGO_TARGET_DIR="$E/target" \
  CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
  cargo +1.94.1 build --offline --locked --release -j "$JOBS" \
    -p bloch-pos-node --bin bloch-pos --example hf3_rehearsal_tool \
    --features flag-day-e10400-rehearsal ) 2>&1 | tee "$E/build/cargo-build.log"

cp "$E/target/release/bloch-pos" "$E/bin/bloch-pos-REHEARSAL-ONLY"
cp "$E/target/release/examples/hf3_rehearsal_tool" "$E/bin/hf3_rehearsal_tool"
"$E/bin/bloch-pos-REHEARSAL-ONLY" --version | tee "$E/build/version.txt"
( cd "$E/bin" && shasum -a 256 bloch-pos-REHEARSAL-ONLY hf3_rehearsal_tool > SHA256SUMS && cat SHA256SUMS )
log "BUILD OK: $E/bin"
