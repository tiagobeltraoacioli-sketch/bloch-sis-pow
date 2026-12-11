#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Self-test for the scoring half of the hardened-clippy ratchet.
#
# The ratchet is a BLOCKING gate on both pipelines, and it is the kind of gate
# that fails silently in the safe-looking direction: when its counter and the
# lint it is counting disagree, the job goes green and nobody learns anything.
# That is exactly what happened — `-W clippy::arithmetic_side_effects` emits at
# warning severity and the ratchet counted `^error`, so 199 unchecked
# arithmetic findings in live consensus scored as zero for as long as the gate
# existed. A green gate is not evidence that a gate works.
#
# So the two halves are separate on purpose: hardened-clippy.sh runs cargo and
# writes a JSON log per crate; hardened-clippy-score.py only reads such a log.
# This test writes those logs BY HAND and pins the outcomes — including the one
# that regressed. It needs no Rust toolchain and no compile.
#
# Usage: bash scripts/hardened-clippy.selftest.sh
set -uo pipefail
cd "$(dirname "$0")/.."
SCORE=scripts/hardened-clippy-score.py

W="$(mktemp -d "${TMPDIR:-/tmp}/hardened-clippy-selftest.XXXXXX")"
trap 'rm -rf "$W"' EXIT
fails=0

# fixture <file> <spec...>  — spec words are lint:count, or a bare literal:
#   nofinish        omit the build-finished record (a void run)
#   dup             repeat the previous finding verbatim
#   @lib @bin @build-script
#                   the target the findings that follow belong to (@lib first).
#                   Cargo compiles a package's build script, then its library,
#                   then its binaries, and stops at the first that fails.
#   could-not-compile
#                   cargo's own closing line for a build script that failed
# Everything else is `<lint-or-E-code>:<n>` at the severity clippy really uses.
#
# As cargo does, the fixture closes every target it names with an artifact
# record unless a finding at `error` severity withheld it.
fixture() {
  local out="$1"; shift
  python3 - "$out" "$@" <<'PY'
import json, sys

out, specs = sys.argv[1], sys.argv[2:]
lines, finish, last = [], True, None
has_error = False
PACKAGE = "path+file:///test#bloch-pos-committee@0.1.0"
KINDS = {"@lib": "lib", "@bin": "bin", "@build-script": "custom-build"}
# Each target has its own sources: a finding is identified by its location.
SOURCES = {
    "lib": "crates/bloch-pos-committee/src/transition.rs",
    "bin": "crates/bloch-pos-committee/src/main.rs",
    "custom-build": "crates/bloch-pos-committee/build.rs",
}
kind = "lib"
named, failed = ["lib"], set()

def emit(code, level, text, n):
    global last, has_error
    if level == "error":
        failed.add(kind)
    for i in range(n):
        msg = {
            "message": text,
            "code": None if code is None else {"code": code, "explanation": None},
            "level": level,
            "spans": [{
                "file_name": SOURCES[kind],
                "line_start": 100 + len(lines) + i,
                "column_start": 9,
                "is_primary": True,
            }],
            "rendered": f"{level}: {text}\n",
        }
        has_error |= level == "error"
        last = {"reason": "compiler-message", "package_id": PACKAGE, "target": {"kind": [kind]}, "message": msg}
        lines.append(json.dumps(last))

SEV = {
    "clippy::unwrap_used": ("error", "used `unwrap()` on a `Result` value"),
    "clippy::expect_used": ("error", "used `expect()` on a `Result` value"),
    # The whole point: requested with -W, so clippy emits it as a WARNING.
    "clippy::arithmetic_side_effects":
        ("warning", "arithmetic operation that can potentially result in unexpected side-effects"),
    "clippy::absurd_extreme_comparisons":
        ("error", "this comparison involving the minimum or maximum element for this type"),
    "clippy::needless_range_loop": ("warning", "the loop variable is only used to index"),
}
# The panic lints as the gate requests them when it must reach every target of
# a package: by name, at warning severity.
WARNED = {"unwrap-warning": ("clippy::unwrap_used", "warning", "used `unwrap()` on a `Result` value")}

tail_text = []
for spec in specs:
    if spec == "nofinish":
        finish = False
        continue
    if spec == "dup":
        lines.append(json.dumps(last))
        continue
    if spec in KINDS:
        kind = KINDS[spec]
        if kind not in named:
            named.append(kind)
        continue
    if spec == "could-not-compile":
        tail_text.append("error: could not compile `bloch-pos-committee` (build script) due to 1 previous error")
        continue
    if spec == "nolib":
        named.remove("lib")
        continue
    head, _, tail = spec.rpartition(":")
    code, n = (head, int(tail)) if tail.isdigit() else (spec, 1)
    if code.startswith("E") and code[1:].isdigit():
        emit(code, "error", "mismatched types", n)
    elif code == "summary":
        emit(None, "error", "aborting due to 12 previous errors", n)
    elif code in WARNED:
        emit(*WARNED[code], n)
    else:
        lvl, text = SEV[code]
        emit(code, lvl, text, n)

# A target that compiled leaves an artifact record; one stopped by a finding
# at `error` severity leaves none, and cargo builds nothing after it.
if finish:
    for built in named:
        if built in failed:
            break
        lines.append(json.dumps({"reason": "compiler-artifact", "package_id": PACKAGE, "target": {"kind": [built]}}))
lines.extend(tail_text)

# cargo interleaves its own non-JSON chatter on stderr; the scorer must skip it.
lines.insert(0, "warning: profiles for the non root package will be ignored")
if finish:
    lines.append(json.dumps({"reason": "build-finished", "success": not has_error}))
open(out, "w").write("\n".join(lines) + "\n")
PY
}

# case <name> <expected-exit> <expected-substring> <baselines...> -- <fixture spec...>
# KINDS (default "lib") is the list of target kinds the gate asks cargo for.
case_() {
  local name="$1" want_rc="$2" want_txt="$3" bp="$4" ba="$5" bo="$6"; shift 6
  [ "${1:-}" = "--" ] && shift
  local log="$W/$name.json" outf="$W/$name.out"
  fixture "$log" "$@"
  local expect=() k
  for k in ${KINDS:-lib}; do expect+=(--expect-kind "$k"); done
  python3 "$SCORE" --pkg bloch-pos-committee \
    --panics "$bp" --arith "$ba" --other "$bo" "${expect[@]}" "$log" >"$outf" 2>&1
  local rc=$?
  # argparse exits 2 as well; a usage error is not a verdict of the scorer.
  if grep -qF "usage:" "$outf"; then
    echo "  FAIL $name — the scorer rejected its arguments"; sed 's/^/        /' "$outf"
    fails=$((fails + 1)); return
  fi
  if [ "$rc" -ne "$want_rc" ]; then
    echo "  FAIL $name — exit $rc, expected $want_rc"; sed 's/^/        /' "$outf"
    fails=$((fails + 1)); return
  fi
  if ! grep -qF -- "$want_txt" "$outf"; then
    echo "  FAIL $name — expected to find: $want_txt"; sed 's/^/        /' "$outf"
    fails=$((fails + 1)); return
  fi
  echo "  ok   $name"
}

echo "hardened-clippy self-test"

# ── THE REGRESSION THIS EXISTS FOR ───────────────────────────────────────────
# One unchecked arithmetic op above baseline must fail the gate. Under the old
# `grep -cE '^error'` counter this log scored 0 findings and went green, which
# is how 199 of them accumulated in live consensus behind a passing job.
case_ arith-rises 1 "FAIL arith" \
  0 2 0 -- clippy::arithmetic_side_effects:3

# ...and the same signal must be visible at all: at baseline it reports the
# real number, not zero.
case_ arith-counted 0 "OK arith: at baseline (3)" \
  0 3 0 -- clippy::arithmetic_side_effects:3

# ── THE SIGNALS RATCHET SEPARATELY ───────────────────────────────────────────
# A new panic site fails even while arithmetic sits exactly at baseline.
case_ panic-rises 1 "FAIL panics" \
  1 3 0 -- clippy::unwrap_used:2 clippy::arithmetic_side_effects:3

# A deny-level lint that is neither panic nor arithmetic lands in `other` and
# still fails — the catch-all that makes "emitted but uncounted" unrepeatable.
case_ other-rises 1 "FAIL other" \
  0 0 0 -- clippy::absurd_extreme_comparisons:3

# ...and it does NOT inflate the panic count. This is the conflation that made
# bloch-pos-committee read 12 against a correct baseline of 9.
case_ other-not-panics 0 "OK panics: at baseline (9)" \
  9 0 3 -- clippy::unwrap_used:9 clippy::absurd_extreme_comparisons:3

# Pedantic warnings are requested for the reviewer, not ratcheted; they must
# not be scored into any of the three counts.
case_ pedantic-ignored 0 "OK arith: at baseline (0)" \
  0 0 0 -- clippy::needless_range_loop:5

case_ improved 0 "IMPROVED arith" \
  0 5 0 -- clippy::arithmetic_side_effects:2

case_ at-baseline 0 "OK panics: at baseline (2)" \
  2 0 0 -- clippy::unwrap_used:2

# ── THE MEASUREMENT MUST BE VOID, NOT CLEAN ──────────────────────────────────
# No build-finished record: cargo never linted the crate. A counter alone reads
# that as a perfect score.
case_ did-not-run 2 "DID NOT RUN" \
  9 199 3 -- nofinish

case_ missing-log 2 "DID NOT RUN" 0 0 0 -- nofinish
rm -f "$W/missing-log.json"
python3 "$SCORE" --pkg p --panics 0 --arith 0 --other 0 --expect-kind lib "$W/missing-log.json" \
  >"$W/missing.out" 2>&1
if [ $? -eq 2 ] && grep -qF "DID NOT RUN" "$W/missing.out"; then
  echo "  ok   absent-log"
else
  echo "  FAIL absent-log — a log that does not exist must be void, not clean"
  fails=$((fails + 1))
fi

# A crate that does not compile must not be scored as findings.
case_ build-failure 2 "BUILD FAILURE" \
  9 199 3 -- E0308:2 clippy::arithmetic_side_effects:400

# rustc's closing `aborting due to N previous errors` is a summary of the
# findings, not a finding.
case_ summary-not-counted 0 "OK other: at baseline (0)" \
  1 0 0 -- clippy::unwrap_used:1 summary:1

# cargo replays a diagnostic once per target sharing the file; identity counts.
case_ duplicates-collapse 0 "OK arith: at baseline (1)" \
  0 1 0 -- clippy::arithmetic_side_effects:1 dup dup

# ── EVERY TARGET ASKED FOR MUST HAVE BEEN LINTED ─────────────────────────────
# A package is a build script, a library and binaries. Cargo builds them in
# that order and stops at the first that fails, so records that name the
# package do not show that each target was linted. These logs have the shape
# cargo writes when it stops early; a count taken from them is void.

# The build script holds the one accepted panic site, at `error` severity.
# Cargo compiles nothing after it. The count is 1 against a baseline of 1.
KINDS="lib bin" case_ build-script-stops-the-run 2 "the package's build script did not compile; no target was linted" \
  1 0 0 -- @build-script clippy::expect_used:1 could-not-compile

# ...and the verdict must not be printed beside the refusal.
if grep -qF "at baseline" "$W/build-script-stops-the-run.out"; then
  echo "  FAIL build-script-stops-the-run — a void run printed a baseline verdict"
  fails=$((fails + 1))
fi

# The library is linted and carries the accepted sites at `error` severity;
# cargo stops before the binary. Four against a baseline of four.
KINDS="lib bin" case_ library-stops-before-binary 2 "target kind(s) not linted: bin" \
  4 0 0 -- clippy::expect_used:4

# The same findings as warnings let cargo reach the binary, and the binary's
# own findings are then counted with the library's.
KINDS="lib bin" case_ binary-linted-and-counted 1 "FAIL panics: 6 findings, baseline 4" \
  4 0 0 -- unwrap-warning:4 @bin unwrap-warning:2

KINDS="lib bin" case_ both-targets-at-baseline 0 "OK panics: at baseline (6)" \
  6 3 0 -- unwrap-warning:4 @bin unwrap-warning:2 clippy::arithmetic_side_effects:3

# A build script that compiles is not a linted target: with nothing after it
# the run is void, and its findings still count once the targets are there.
KINDS="lib" case_ build-script-alone-is-not-the-package 2 "target kind(s) not linted: lib" \
  0 0 0 -- @build-script clippy::needless_range_loop:1 nolib

KINDS="lib bin" case_ build-script-findings-count 1 "FAIL panics: 1 findings, baseline 0" \
  0 0 0 -- @build-script unwrap-warning:1 @lib @bin

# ── THE DRIVER ASKS FOR WHAT IT SAYS IT ASKS FOR ─────────────────────────────
# hardened-clippy.sh cannot run here (it needs the toolchain), so its text is
# read: every `ratchet` line must name exactly the target kinds its cargo
# arguments select, and no signal may be requested at a severity that stops
# cargo before the last target of a package.
if python3 - scripts/hardened-clippy.sh >"$W/driver.out" 2>&1 <<'PY'
import re, shlex, sys

text = open(sys.argv[1], encoding="utf-8").read()
problems = []

flags = re.search(r"^HARDENED=\(\n(.*?)^\)", text, re.S | re.M)
if not flags:
    problems.append("no HARDENED=( ... ) block")
else:
    words = shlex.split(flags.group(1), comments=True)
    if not {"clippy::unwrap_used", "clippy::expect_used", "clippy::arithmetic_side_effects"} <= set(words):
        problems.append("HARDENED does not request the three counted lints")
    for word in words:
        if word.startswith("clippy::"):
            continue
        if word not in ("-W", "--warn"):
            problems.append(f"HARDENED requests a lint with `{word}`; only -W reaches every target")

calls = re.findall(r"^ratchet (?:[^\n]*\\\n)*[^\n]*", text, re.M)
if len(calls) < 5:
    problems.append(f"expected at least 5 ratchet lines, read {len(calls)}")
for call in calls:
    words = shlex.split(call.replace("\\\n", " "))
    label, package, kinds, cargo = words[1], words[2], words[6], words[7:]
    if not all(word.isdigit() for word in words[3:6]):
        problems.append(f"{package}: baselines are not three numbers: {words[3:6]}")
    asked = set()
    if "--lib" in cargo:
        asked.add("lib")
    if "--bins" in cargo:
        asked.add("bin")
    unknown = [a for a in cargo if a.startswith("--") and a.split("=")[0] in
               ("--bin", "--example", "--examples", "--test", "--tests", "--bench", "--benches", "--all-targets")]
    if unknown:
        problems.append(f"{package}: target selection {unknown} has no --expect-kind mapping in this check")
    if not asked:
        problems.append(f"{package}: the cargo arguments select no target explicitly")
    if set(kinds.split(",")) != asked:
        problems.append(f"{package}: kinds `{kinds}` but the cargo arguments ask for {sorted(asked)}")
    if "--no-deps" not in cargo:
        problems.append(f"{package}: --no-deps is missing")

for problem in problems:
    print(problem)
sys.exit(1 if problems else 0)
PY
then
  echo "  ok   driver-kinds-match-cargo-arguments"
else
  echo "  FAIL driver-kinds-match-cargo-arguments"; sed 's/^/        /' "$W/driver.out"
  fails=$((fails + 1))
fi

echo
if [ "$fails" -ne 0 ]; then
  echo "hardened-clippy self-test: $fails FAILED"
  exit 1
fi
echo "hardened-clippy self-test: OK"
