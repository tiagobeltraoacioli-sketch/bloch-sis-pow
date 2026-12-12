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
#   @bin:NAME       the same for a binary target called NAME (@bin is `tool`)
#   site:LINE       one panic site, at warning severity, on line LINE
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
# A target is (kind, name), as in cargo's records.
LIB = ("lib", "bloch_pos_committee")
KINDS = {"@lib": LIB, "@bin": ("bin", "tool"), "@build-script": ("custom-build", "build-script-build")}
# Each target has its own sources: a finding is identified by its location.
def source(target):
    return {
        "lib": "crates/bloch-pos-committee/src/transition.rs",
        "bin": f"crates/bloch-pos-committee/src/bin/{target[1]}.rs",
        "custom-build": "crates/bloch-pos-committee/build.rs",
    }[target[0]]
def record(target):
    return {"kind": [target[0]], "name": target[1]}
kind = LIB
named, failed = [LIB], set()

def emit(code, level, text, n, line=None):
    global last, has_error
    if level == "error":
        failed.add(kind)
    for i in range(n):
        msg = {
            "message": text,
            "code": None if code is None else {"code": code, "explanation": None},
            "level": level,
            "spans": [{
                "file_name": source(kind),
                "line_start": 100 + len(lines) + i if line is None else line,
                "column_start": 9,
                "is_primary": True,
            }],
            "rendered": f"{level}: {text}\n",
        }
        has_error |= level == "error"
        last = {"reason": "compiler-message", "package_id": PACKAGE, "target": record(kind), "message": msg}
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
    if spec in KINDS or spec.startswith("@bin:"):
        kind = KINDS[spec] if spec in KINDS else ("bin", spec[len("@bin:"):])
        if kind not in named:
            named.append(kind)
        continue
    if spec.startswith("site:"):
        emit(*WARNED["unwrap-warning"], 1, line=int(spec[len("site:"):]))
        continue
    if spec == "could-not-compile":
        tail_text.append("error: could not compile `bloch-pos-committee` (build script) due to 1 previous error")
        continue
    if spec == "nolib":
        named.remove(LIB)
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
        lines.append(json.dumps({"reason": "compiler-artifact", "package_id": PACKAGE, "target": record(built)}))
lines.extend(tail_text)

# cargo interleaves its own non-JSON chatter on stderr; the scorer must skip it.
lines.insert(0, "warning: profiles for the non root package will be ignored")
if finish:
    lines.append(json.dumps({"reason": "build-finished", "success": not has_error}))
open(out, "w").write("\n".join(lines) + "\n")
PY
}

# case <name> <expected-exit> <expected-substring> <baselines...> -- <fixture spec...>
# KINDS (default "lib") is the list of targets the gate asks cargo for: `lib`,
# and `bin:NAME` for each binary (the fixture's @bin is called `tool`).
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
KINDS="lib bin:tool" case_ build-script-stops-the-run 2 "the package's build script did not compile; no target was linted" \
  1 0 0 -- @build-script clippy::expect_used:1 could-not-compile

# ...and the verdict must not be printed beside the refusal.
if grep -qF "at baseline" "$W/build-script-stops-the-run.out"; then
  echo "  FAIL build-script-stops-the-run — a void run printed a baseline verdict"
  fails=$((fails + 1))
fi

# The library is linted and carries the accepted sites at `error` severity;
# cargo stops before the binary. Four against a baseline of four.
KINDS="lib bin:tool" case_ library-stops-before-binary 2 "target kind(s) not linted: bin" \
  4 0 0 -- clippy::expect_used:4

# The same findings as warnings let cargo reach the binary, and the binary's
# own findings are then counted with the library's.
KINDS="lib bin:tool" case_ binary-linted-and-counted 1 "FAIL panics: 6 findings, baseline 4" \
  4 0 0 -- unwrap-warning:4 @bin unwrap-warning:2

KINDS="lib bin:tool" case_ both-targets-at-baseline 0 "OK panics: at baseline (6)" \
  6 3 0 -- unwrap-warning:4 @bin unwrap-warning:2 clippy::arithmetic_side_effects:3

# A build script that compiles is not a linted target: with nothing after it
# the run is void, and its findings still count once the targets are there.
KINDS="lib" case_ build-script-alone-is-not-the-package 2 "target kind(s) not linted: lib" \
  0 0 0 -- @build-script clippy::needless_range_loop:1 nolib

KINDS="lib bin:tool" case_ build-script-findings-count 1 "FAIL panics: 1 findings, baseline 0" \
  0 0 0 -- @build-script unwrap-warning:1 @lib @bin

# ── EVERY BINARY, NOT ONE OF THEM ────────────────────────────────────────────
# A package can hold several binaries, so each is asked for by name. One that
# was linted does not stand for another, and the list of names cannot fall
# behind the package: a binary cargo built that the gate does not name voids
# the run as well.
KINDS="lib bin:tool bin:other" case_ one-binary-does-not-stand-for-another 2 "target kind(s) not linted: bin:other" \
  0 0 0 -- @bin

KINDS="lib bin:tool bin:other" case_ every-named-binary-linted 0 "OK panics: at baseline (2)" \
  2 0 0 -- @bin unwrap-warning:1 @bin:other unwrap-warning:1

KINDS="lib bin:tool" case_ a-binary-the-gate-does-not-name 2 "binary target(s) in the log that the gate does not name: other" \
  2 0 0 -- @bin unwrap-warning:1 @bin:other unwrap-warning:1

KINDS="lib" case_ a-binary-when-only-the-library-is-asked 2 "binary target(s) in the log that the gate does not name: tool" \
  0 0 0 -- @bin

KINDS="lib bin" case_ a-binary-asked-for-without-its-name 2 "does not say which binary" \
  0 0 0 -- @bin

# ── THE PANIC SITES IN THE JOB LOG ───────────────────────────────────────────
# The three counts cannot show a site that goes while another comes. The list
# of sites can, if it is complete: these logs hold twenty sites, more than
# `--show` allows a list of findings, and the scorer is called as the driver
# calls it (no `--show`).
printed_sites() { sed -n '/^  panic sites/,$p' "$1" | grep -c '^    crates/'; }
list_check() {  # list_check <name> <condition...>: the condition is a command
  local name="$1"; shift
  if "$@"; then echo "  ok   $name"; else echo "  FAIL $name"; fails=$((fails + 1)); fi
}

case_ sites-all-listed 0 "panic sites (20, every one listed):" \
  20 0 0 -- unwrap-warning:19 site:900
sites_all_listed() { [ "$(printed_sites "$W/sites-all-listed.out")" -eq 20 ]; }
list_check sites-list-is-not-cut sites_all_listed

# The same count, one site replaced by another: the verdicts are equal and
# the job logs are not. The site that differs is the last of the twenty.
case_ sites-swapped 0 "OK panics: at baseline (20)" \
  20 0 0 -- unwrap-warning:19 site:901
swap_is_visible() {
  ! cmp -s "$W/sites-all-listed.out" "$W/sites-swapped.out" \
    && grep -q ':900:9$' "$W/sites-all-listed.out" && ! grep -q ':901:9$' "$W/sites-all-listed.out" \
    && grep -q ':901:9$' "$W/sites-swapped.out" && ! grep -q ':900:9$' "$W/sites-swapped.out" \
    && [ "$(diff "$W/sites-all-listed.out" "$W/sites-swapped.out" | grep -c '^[<>]')" -eq 2 ]
}
list_check sites-swap-changes-the-output swap_is_visible

# The order does not follow the order of the log: two logs with the same
# sites print the same list.
case_ sites-in-another-order 0 "panic sites (20, every one listed):" \
  20 0 0 -- site:900 unwrap-warning:19
same_sites_same_list() {
  # The nineteen generated sites sit one line lower in this log; the fixed
  # order is what is checked: line numbers ascend, and 900 comes last.
  sed -n '/^  panic sites/,$p' "$W/sites-in-another-order.out" | grep '^    crates/' \
    | awk -F: '{ if ($2 + 0 < last) bad = 1; last = $2 + 0 } END { exit bad || last != 900 }'
}
list_check sites-order-is-fixed same_sites_same_list

# A list of findings that `--show` cuts says how many entries it left out,
# and the complete list of panic sites still follows it.
case_ findings-list-cut-with-a-count 1 "... and 8 more not shown (--show 12)." \
  0 0 0 -- unwrap-warning:19 site:900
cut_list_is_complete_below() { [ "$(printed_sites "$W/findings-list-cut-with-a-count.out")" -eq 20 ]; }
list_check findings-cut-but-sites-complete cut_list_is_complete_below

# ── THE DRIVER ASKS FOR WHAT IT SAYS IT ASKS FOR ─────────────────────────────
# hardened-clippy.sh cannot run here (it needs the toolchain), so its text is
# read: every `ratchet` line must name exactly the target kinds its cargo
# arguments select, each binary by its name, and no signal may be requested at
# a severity that stops cargo before the last target of a package.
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
    named = set()
    for item in kinds.split(","):
        kind, _, name = item.partition(":")
        named.add(kind)
        # A package has one library; its binaries are asked for one by one.
        if (kind == "bin") != bool(name):
            problems.append(f"{package}: `{item}`: a binary is asked for by name (bin:NAME), a library is not")
    if named != asked:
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
