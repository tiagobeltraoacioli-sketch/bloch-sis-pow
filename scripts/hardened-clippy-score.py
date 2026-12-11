#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Score one crate's hardened-clippy run against its recorded baselines.

Split out of scripts/hardened-clippy.sh for the same reason the fleet gate
sweep is split: the half that runs cargo cannot be exercised without a
toolchain and twenty minutes, so the half that decides pass/fail reads a file
and nothing else. scripts/hardened-clippy.selftest.sh writes those files by
hand and pins the outcomes.

WHY JSON AND NOT `grep ^error`
------------------------------
The ratchet used to count lines matching `^error` in clippy's human output.
That silently discarded an entire signal the profile asks for:
`-W clippy::arithmetic_side_effects` is a WARNING, so every unchecked add,
sub, mul and index offset in consensus and emission code was emitted, printed,
and scored as zero — 199 of them in bloch-pos-committee alone, under a
docstring that said unchecked arithmetic was denied.

Severity is the wrong axis anyway: it is a property of the -W/-D flag, not of
the finding. `--message-format=json` carries the LINT NAME, so each signal is
counted by identity and a reworded diagnostic or a flipped severity cannot
move a count. The three signals are ratcheted separately because they are
separately meaningful, and because conflating them already went wrong once:
the `^error` count for bloch-pos-committee had drifted to 12 against a
baseline of 9, but the 3 extra were `absurd_extreme_comparisons` — deny-level
by default, and not panic sites at all. The panic baseline had been right the
whole time; the counter was measuring something else.

  panics : clippy::unwrap_used, clippy::expect_used — a panic reachable from
           an untrusted block or tx is a remote node-kill.
  arith  : clippy::arithmetic_side_effects — an overflow in emission or stake
           accounting is an inflation / accounting bug.
  other  : anything else clippy or rustc raised at `error` severity. The
           catch-all exists so that no future deny-level lint can be emitted
           and go uncounted, which is the exact bug above.

WHICH TARGETS WERE LINTED
-------------------------
A package is several compilation targets: a library, binaries, and possibly a
build script that cargo compiles and runs before any of them. Cargo stops at
the first target that fails, so a record that names the package says nothing
about the targets that come after it. The caller therefore names every target
kind its cargo arguments ask for (`--expect-kind lib`, `--expect-kind bin`),
and a kind counts as linted only on evidence that the lint pass over it ran to
its end: cargo's artifact record for a target of that kind, or a lint raised
at `error` severity in one (which is what withholds the artifact). Records of
the build script are counted as findings and never as a linted target, and a
build script that fails to compile voids the run: nothing after it was built.

A package has one library and any number of binaries, so a binary is asked
for by name (`--expect-kind bin:NAME`, once for each): one binary that was
linted says nothing about another. Every binary named must have been linted,
and a binary of the package that is in the log without having been named
voids the run, so the list cannot fall behind the package.

WHAT IS PRINTED
---------------
The panic sites are printed on every run, every one of them, in a fixed order
(file, line, column) under a line that carries their number. A count that
stays the same while one site goes and another comes is then a changed line
in the job log, which the three counts alone would not show. `--show` does
not apply to that list. It limits the findings printed with a failure, and a
list it cuts ends with the number of entries left out.

Usage:
  hardened-clippy-score.py --pkg PKG --panics N --arith N --other N \
      --expect-kind KIND [--expect-kind KIND ...] [--show N] LOGFILE

  KIND is `lib`, or `bin:NAME` for the binary target NAME.

Exit: 0 at-or-below every baseline, 1 a count rose, 2 the run is void (the
crate, or one of the target kinds asked for, never got linted, or it failed to
build for a reason that is not a lint).
"""

from __future__ import annotations

import argparse
import json
import re
from urllib.parse import unquote, urlsplit
from pathlib import PurePosixPath
import sys

PANIC_LINTS = {"clippy::unwrap_used", "clippy::expect_used"}
ARITH_LINTS = {"clippy::arithmetic_side_effects"}

# rustc's own hard errors carry an E-code; lints never do. A crate that fails
# to build for a syntax error or a missing feature must not be scored as
# findings — that reads as "clean" the moment the error count happens to sit
# under a baseline.
def _is_rustc_error_code(code: str | None) -> bool:
    return bool(code) and code[0] == "E" and code[1:].isdigit()


# rustc closes a failed compilation with a codeless `error: aborting due to N
# previous errors`. It is a summary of the findings, not a finding.
_SUMMARY_PREFIXES = ("aborting due to", "could not compile")


def matches_package(record: dict, package: str) -> bool:
    identity = record.get("package_id", "")
    if not isinstance(identity, str):
        return False
    # Cargo omits #name@ when the package name equals the source path's
    # final component: path+file:///.../bloch-pos-node#0.1.0-mainnet.
    # This is the Cargo package identity, not a diagnostic source-file path.
    if identity.startswith(package + " "):
        return True  # historical "name version (source)" form
    source, separator, fragment = identity.rpartition("#")
    if not separator:
        return False
    if "@" in fragment:
        return fragment.split("@", 1)[0] == package
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)*", fragment):
        return False
    parsed = urlsplit(source)
    return parsed.scheme in ("path+file", "registry+https", "registry+http") and PurePosixPath(unquote(parsed.path)).name == package



# Cargo's name for the target that is a package's build script.
BUILD_SCRIPT_KIND = "custom-build"

# Stands for the name of a binary target whose record carries none.
UNNAMED_TARGET = "<unnamed>"

# Every kind cargo reports for a library target. `--lib` selects the package's
# library whatever its crate types are, so they all answer to "lib".
_LIBRARY_KINDS = {"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"}


def _kinds(record: dict) -> set:
    """The target kinds of one cargo record, with library kinds as "lib".

    Empty when the record carries no target: such a record is evidence that
    cargo touched the package, never that a particular target was linted.
    """
    target = record.get("target")
    if not isinstance(target, dict):
        return set()
    kinds = target.get("kind")
    if not isinstance(kinds, list):
        return set()
    return {"lib" if kind in _LIBRARY_KINDS else kind for kind in kinds if isinstance(kind, str)}


def _binaries(record: dict) -> set:
    """The name of the binary target one cargo record belongs to, if any.

    A record of a binary that carries no name still counts as a binary seen:
    it can never match a name the caller asked for.
    """
    if "bin" not in _kinds(record):
        return set()
    name = record["target"].get("name")
    return {name if isinstance(name, str) and name else UNNAMED_TARGET}


def _site_order(location: str) -> tuple:
    """Sort key of a `file:line:column` location: by file, then numerically."""
    name, _, rest = location.partition(":")
    line, _, column = rest.partition(":")
    return (name, int(line) if line.isdigit() else 0, int(column) if column.isdigit() else 0, location)


def print_cut(lines: list, limit: int) -> None:
    """Print at most `limit` of `lines`, and say how many were left out."""
    shown = lines[: max(limit, 0)]
    for line in shown:
        print(line)
    hidden = len(lines) - len(shown)
    if hidden > 0:
        print(f"    ... and {hidden} more not shown (--show {limit}).")


def score(path: str, package: str) -> dict:
    ran = False
    success = None
    target_seen = False
    linted = set()  # target kinds whose lint pass is known to have finished
    linted_binaries = set()  # binary targets, by name, of which the same is known
    seen_binaries = set()  # binary targets of the package with any record at all
    build_script_errors = []
    foreign_errors = []
    cargo_errors = []
    findings = []  # (level, code, location, text)
    seen = set()
    parse_errors = 0

    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                if line.startswith("error:") and not line.startswith("error: could not compile"):
                    cargo_errors.append(line)
                continue  # cargo's own chatter on stderr; not a diagnostic
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                parse_errors += 1
                continue
            if not isinstance(rec, dict):
                continue
            if rec.get("reason") == "build-finished":
                ran = True
                success = rec.get("success")
                continue
            if rec.get("reason") == "compiler-artifact" and matches_package(rec, package):
                target_seen = True
                # The artifact is written after the last lint pass over the
                # target. The build script's artifact is not a linted target.
                linted |= _kinds(rec) - {BUILD_SCRIPT_KIND}
                linted_binaries |= _binaries(rec)
                seen_binaries |= _binaries(rec)
            if rec.get("reason") != "compiler-message":
                continue
            msg = rec.get("message") or {}
            level = msg.get("level")
            if not matches_package(rec, package):
                if level == "error":
                    foreign_errors.append(msg.get("message", "dependency compilation failed"))
                continue
            target_seen = True
            seen_binaries |= _binaries(rec)
            if level not in ("error", "warning"):
                continue
            text = msg.get("message") or ""
            code = (msg.get("code") or {}).get("code")
            kinds = _kinds(rec)
            if BUILD_SCRIPT_KIND in kinds:
                if level == "error":
                    build_script_errors.append(text)
            elif level == "error" and code and not _is_rustc_error_code(code):
                # A lint at `error` severity does not cut the lint pass
                # short: rustc reports it with the target's other findings
                # and then withholds the artifact. The target was linted.
                linted |= kinds
                linted_binaries |= _binaries(rec)
            if code is None and text.startswith(_SUMMARY_PREFIXES):
                continue

            loc = "?"
            for span in msg.get("spans") or []:
                if span.get("is_primary"):
                    loc = f"{span.get('file_name')}:{span.get('line_start')}:{span.get('column_start')}"
                    break

            # cargo replays the same diagnostic once per target that shares the
            # source file (lib + test harness). Identity, not emission count.
            key = (code, loc, text)
            if key in seen:
                continue
            seen.add(key)
            findings.append((level, code, loc, text))

    panics = [f for f in findings if f[1] in PANIC_LINTS]
    arith = [f for f in findings if f[1] in ARITH_LINTS]
    broken = [f for f in findings if f[0] == "error" and _is_rustc_error_code(f[1])]
    other = [
        f
        for f in findings
        if f[0] == "error"
        and f[1] not in PANIC_LINTS
        and f[1] not in ARITH_LINTS
        and not _is_rustc_error_code(f[1])
    ]
    return {
        "ran": ran,
        "success": success,
        "target_seen": target_seen,
        "linted": linted,
        "linted_binaries": linted_binaries,
        "seen_binaries": seen_binaries,
        "build_script_errors": build_script_errors,
        "foreign_errors": foreign_errors,
        "cargo_errors": cargo_errors,
        "parse_errors": parse_errors,
        "panics": panics,
        "arith": arith,
        "other": other,
        "broken": broken,
    }


def main() -> int:
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--pkg", required=True)
    ap.add_argument("--panics", type=int, required=True)
    ap.add_argument("--arith", type=int, required=True)
    ap.add_argument("--other", type=int, required=True)
    ap.add_argument(
        "--expect-kind",
        action="append",
        required=True,
        metavar="KIND",
        help="a target the cargo arguments ask for: `lib`, or `bin:NAME` for each binary; "
        "repeat for each. The run is void unless every one of them was linted.",
    )
    ap.add_argument(
        "--show",
        type=int,
        default=12,
        help="max findings to print with a failure; a list that is cut says by how many. "
        "The panic sites are always printed in full.",
    )
    ap.add_argument("logfile")
    args = ap.parse_args()

    try:
        r = score(args.logfile, args.pkg)
    except OSError as exc:
        print(f"  DID NOT RUN — cannot read the clippy log: {exc}")
        return 2

    # A ratchet that counts findings will read "0 findings, improved!" out of a
    # run that never started: a bad working directory, a renamed package, a
    # cargo that could not resolve the workspace. cargo emits exactly one
    # build-finished record per invocation, success or failure, so its absence
    # means the measurement is void — not clean.
    if not r["ran"]:
        print(f"  DID NOT RUN — no build-finished record for `{args.pkg}`.")
        print("  This is a harness failure, not a clean crate.")
        return 2

    if not r["target_seen"]:
        print(f"  DID NOT RUN — no diagnostic or artifact for `{args.pkg}`.")
        return 2

    # Cargo compiles and runs a package's build script before any target of
    # the package. When it does not compile, the records that name the
    # package are the build script's alone, and counting them would report a
    # baseline for targets that were never compiled.
    if r["build_script_errors"]:
        print("  BUILD FAILURE — the package's build script did not compile; no target was linted.")
        print_cut([f"    {text}" for text in r["build_script_errors"]], args.show)
        return 2
    if r["parse_errors"] or r["foreign_errors"] or r["cargo_errors"]:
        print("  BUILD FAILURE — malformed diagnostics or a dependency/Cargo error prevents scoring.")
        return 2
    # Deny-level lints intentionally produce a failed build at an accepted
    # baseline. That is the only unsuccessful-build exception; a failure
    # without an attributable lint is not a zero-finding measurement.
    explained_failure = any(f[0] == "error" and (f[1] or "").startswith("clippy::")
                            for group in ("panics", "arith", "other") for f in r[group])
    if r["success"] is not True and not (r["success"] is False and explained_failure):
        print("  BUILD FAILURE — unsuccessful build has no attributable deny-level lint.")
        return 2

    if r["broken"]:
        print("  BUILD FAILURE (not a lint finding):")
        print_cut([f"    {code} {loc}  {text}" for _lvl, code, loc, text in r["broken"]], args.show)
        return 2

    # Every target the caller asked cargo for must have been linted. One that
    # is missing was not measured, whatever the others say. The library is
    # asked for by kind; a binary by name, because there can be several.
    expected, expected_binaries = set(), set()
    for item in args.expect_kind:
        kind, named, name = item.partition(":")
        kind = "lib" if kind in _LIBRARY_KINDS else kind
        if kind in (BUILD_SCRIPT_KIND, ""):
            print("  DID NOT RUN — `--expect-kind` names a target kind that is never a linted target.")
            return 2
        if kind == "bin":
            if not name:
                print("  DID NOT RUN — `--expect-kind bin` does not say which binary: name each one, `bin:NAME`.")
                return 2
            expected_binaries.add(name)
        elif named:
            print(f"  DID NOT RUN — `--expect-kind {item}`: only a binary target is asked for by name.")
            return 2
        else:
            expected.add(kind)
    missing = sorted(expected - r["linted"])
    missing += sorted(f"bin:{name}" for name in expected_binaries - r["linted_binaries"])
    if missing:
        print(f"  DID NOT RUN — target kind(s) not linted: {', '.join(missing)}.")
        print("  The findings of the kinds that were linted are not a measurement of the package.")
        return 2
    # A binary of the package that cargo built and the caller did not name:
    # had cargo stopped before it, nothing would have said so.
    unnamed = sorted(r["seen_binaries"] - expected_binaries)
    if unnamed:
        print(f"  DID NOT RUN — binary target(s) in the log that the gate does not name: {', '.join(unnamed)}.")
        print("  Name each one (`--expect-kind bin:NAME`), so that a run without it is void.")
        return 2

    rose = False
    for name, baseline in (
        ("panics", args.panics),
        ("arith", args.arith),
        ("other", args.other),
    ):
        found = r[name]
        n = len(found)
        if n > baseline:
            rose = True
            print(f"  FAIL {name}: {n} findings, baseline {baseline}.")
            print("  Something new tripped the hardened profile. Remove it, or argue")
            print("  for it in review — do not raise the baseline to go green.")
            print_cut([f"    {code or '-'} {loc}  {text}" for _lvl, code, loc, text in found], args.show)
        elif n < baseline:
            print(f"  IMPROVED {name}: {n} findings, baseline {baseline}.")
            print("  Lower the baseline in scripts/hardened-clippy.sh to lock it in.")
        else:
            print(f"  OK {name}: at baseline ({n}).")

    # Panic sites are the point of the profile; show them even when at baseline
    # so a swap (one removed, one added) is visible in the job log. Every one
    # is printed, whatever `--show` says: a site left out could be swapped
    # unseen. The order is fixed so that two job logs compare line by line.
    if r["panics"]:
        sites = sorted((loc for _lvl, _code, loc, _text in r["panics"]), key=_site_order)
        print(f"  panic sites ({len(sites)}, every one listed):")
        for loc in sites:
            print(f"    {loc}")

    return 1 if rose else 0


if __name__ == "__main__":
    sys.exit(main())
