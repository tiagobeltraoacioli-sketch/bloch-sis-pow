#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare the vendored PQClean C sources with the upstream release they came from.

WHY THIS EXISTS
---------------
Review of 2026-11-27, finding I3. `crates/pqcrypto-internals/VENDOR.toml` pins a
SHA-256 for every file under `cfiles/` and `include/`, and `tests/vendor_pin.rs`
fails when a file drifts from its pin. That is a tripwire against an edit made
between commits. It says nothing about where the pinned bytes came from: a
commit that replaces a C file AND its pin together keeps the test green.

WHAT THIS DOES
--------------
It closes that gap with one comparison anyone can repeat:

  1. take the upstream release named in VENDOR.toml `[meta]`
     (`<upstream_crate>-<upstream_version>.crate`, the file crates.io serves);
  2. require its SHA-256 to equal `[meta] upstream_crate_sha256`, which is the
     checksum the crates.io index publishes for that version;
  3. require every pinned file to have the same SHA-256 inside that release,
     the set of files under `cfiles/` and `include/` to be the same on both
     sides, and every file on disk to match its pin.

A vendor bump must therefore change `upstream_version` and
`upstream_crate_sha256` to a release that really contains the new bytes, and a
reviewer checks ONE value against crates.io instead of reading C.

The release is read in memory; nothing from it is written to disk or executed.

USAGE
-----
  python3 -I scripts/check-pqcrypto-internals-upstream.py             # cargo's cached copy
  python3 -I scripts/check-pqcrypto-internals-upstream.py --crate F   # a given .crate file
  python3 -I scripts/check-pqcrypto-internals-upstream.py --download  # fetch from crates.io
  python3 -I scripts/check-pqcrypto-internals-upstream.py --selftest

Exit status: 0 identical, 1 a difference was found, 2 the check could not run.
"""

import argparse
import glob
import hashlib
import io
import os
import re
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CRATE_DIR = ROOT / "crates" / "pqcrypto-internals"
PINNED_DIRS = ("cfiles/", "include/")
MAX_CRATE_BYTES = 16 * 1024 * 1024
MAX_MEMBER_BYTES = 8 * 1024 * 1024
HEX64 = re.compile(r"^[0-9a-f]{64}$")
KEY_VALUE = re.compile(r'^([a-z0-9_]+)\s*=\s*"([^"]*)"\s*$')
NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
VERSION = re.compile(r"^[0-9A-Za-z.+-]{1,64}$")


class CheckError(Exception):
    """The check could not run (bad manifest, no release file, bad archive)."""


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def parse_manifest(text):
    """Return (meta, pins) from VENDOR.toml: the subset of TOML that file uses."""
    meta, pins, current = {}, [], None
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "[meta]":
            current = meta
            continue
        if line == "[[file]]":
            current = {}
            pins.append(current)
            continue
        match = KEY_VALUE.match(line)
        if match is None or current is None:
            raise CheckError(f"VENDOR.toml line {number}: not understood: {raw!r}")
        key, value = match.groups()
        if key in current:
            raise CheckError(f"VENDOR.toml line {number}: `{key}` given twice")
        current[key] = value

    for key in ("upstream_crate", "upstream_version", "upstream_crate_sha256"):
        if key not in meta:
            raise CheckError(f"VENDOR.toml [meta] lacks `{key}`")
    if not NAME.match(meta["upstream_crate"]) or not VERSION.match(meta["upstream_version"]):
        raise CheckError("VENDOR.toml [meta] names an impossible crate or version")
    if not HEX64.match(meta["upstream_crate_sha256"]):
        raise CheckError("VENDOR.toml [meta] upstream_crate_sha256 is not 64 lowercase hex digits")

    by_path = {}
    for pin in pins:
        path, digest = pin.get("path"), pin.get("sha256")
        if set(pin) != {"path", "sha256"} or not path or not digest:
            raise CheckError(f"VENDOR.toml [[file]] must hold exactly `path` and `sha256`: {pin!r}")
        if not path.startswith(PINNED_DIRS) or ".." in path.split("/") or "\\" in path:
            raise CheckError(f"VENDOR.toml pins a path outside cfiles/ and include/: {path!r}")
        if not HEX64.match(digest):
            raise CheckError(f"VENDOR.toml pin of {path} is not 64 lowercase hex digits")
        if path in by_path:
            raise CheckError(f"VENDOR.toml pins {path} twice")
        by_path[path] = digest
    if not by_path:
        raise CheckError("VENDOR.toml pins no file")
    return meta, by_path


def upstream_hashes(meta, crate_bytes):
    """SHA-256 of every regular file under cfiles/ and include/ in the release."""
    prefix = f"{meta['upstream_crate']}-{meta['upstream_version']}/"
    found = {}
    try:
        archive = tarfile.open(fileobj=io.BytesIO(crate_bytes), mode="r:gz")
    except (tarfile.TarError, OSError, EOFError) as error:
        raise CheckError(f"the release is not a gzip tar archive: {error}")
    with archive:
        for member in archive:
            if not member.name.startswith(prefix):
                raise CheckError(f"the release holds a path outside {prefix}: {member.name!r}")
            relative = member.name[len(prefix):]
            if not relative.startswith(PINNED_DIRS):
                continue
            if member.isdir():
                continue
            if not member.isfile():
                raise CheckError(f"the release holds a link or special file at {relative!r}")
            if member.size > MAX_MEMBER_BYTES:
                raise CheckError(f"the release file {relative!r} is implausibly large")
            if relative in found:
                raise CheckError(f"the release holds {relative!r} twice")
            found[relative] = sha256_hex(archive.extractfile(member).read())
    return found


def compare(meta, pins, crate_bytes, disk_dir=None):
    """Every difference found, as text. Empty means identical."""
    actual = sha256_hex(crate_bytes)
    if actual != meta["upstream_crate_sha256"]:
        return [
            "the release file is not the one VENDOR.toml records: "
            f"sha256 {actual}, recorded {meta['upstream_crate_sha256']}"
        ]
    upstream = upstream_hashes(meta, crate_bytes)
    problems = []
    for path in sorted(pins):
        if path not in upstream:
            problems.append(f"{path}: pinned here, absent from the upstream release")
        elif upstream[path] != pins[path]:
            problems.append(f"{path}: pin {pins[path]} differs from upstream {upstream[path]}")
    for path in sorted(set(upstream) - set(pins)):
        problems.append(f"{path}: in the upstream release, not pinned here")
    if disk_dir is not None:
        for path in sorted(pins):
            file = disk_dir / path
            if not file.is_file():
                problems.append(f"{path}: pinned, missing on disk")
            elif sha256_hex(file.read_bytes()) != pins[path]:
                problems.append(f"{path}: the file on disk differs from its pin")
    return problems


def cached_crate(meta):
    home = os.environ.get("CARGO_HOME") or os.path.join(os.path.expanduser("~"), ".cargo")
    name = f"{meta['upstream_crate']}-{meta['upstream_version']}.crate"
    for path in sorted(glob.glob(os.path.join(glob.escape(home), "registry", "cache", "*", name))):
        return Path(path)
    return None


def download_crate(meta):
    name, version = meta["upstream_crate"], meta["upstream_version"]
    url = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    request = urllib.request.Request(url, headers={"User-Agent": "vendor-pin-check"})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read(MAX_CRATE_BYTES + 1)
    if len(data) > MAX_CRATE_BYTES:
        raise CheckError("the downloaded release is implausibly large")
    return data, url


def selftest():
    def crate(files, name="demo", version="1.0.0", link=None):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for path, data in files.items():
                info = tarfile.TarInfo(f"{name}-{version}/{path}")
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            if link:
                info = tarfile.TarInfo(f"{name}-{version}/{link}")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                archive.addfile(info)
        return buffer.getvalue()

    def manifest(crate_bytes, pins, digest=None):
        lines = [
            "# comment", "[meta]", 'upstream_crate = "demo"', 'upstream_version = "1.0.0"',
            f'upstream_crate_sha256 = "{digest or sha256_hex(crate_bytes)}"',
        ]
        for path, data in pins.items():
            lines += ["", "[[file]]", f'path = "{path}"', f'sha256 = "{sha256_hex(data)}"']
        return "\n".join(lines) + "\n"

    def run(crate_bytes, text):
        meta, pins = parse_manifest(text)
        return compare(meta, pins, crate_bytes)

    files = {"cfiles/a.c": b"int a;\n", "include/a.h": b"extern int a;\n", "src/lib.rs": b"// rust\n"}
    vendored = {k: v for k, v in files.items() if k.startswith(PINNED_DIRS)}
    good = crate(files)
    cases = []

    cases.append(("identical is accepted", run(good, manifest(good, vendored)) == []))
    edited = dict(vendored, **{"cfiles/a.c": b"int a = 1;\n"})
    cases.append(("an edited file with a matching pin is caught",
                  any("differs from upstream" in p for p in run(good, manifest(good, edited)))))
    added = dict(vendored, **{"cfiles/extra.c": b"int x;\n"})
    cases.append(("a file pinned here but absent upstream is caught",
                  any("absent from the upstream release" in p for p in run(good, manifest(good, added)))))
    fewer = {"cfiles/a.c": vendored["cfiles/a.c"]}
    cases.append(("an upstream file with no pin is caught",
                  any("not pinned here" in p for p in run(good, manifest(good, fewer)))))
    cases.append(("another release than the recorded one is refused",
                  any("not the one VENDOR.toml records" in p
                      for p in run(crate(dict(files, **{"cfiles/a.c": b"int b;\n"})), manifest(good, vendored)))))

    def raises(action):
        try:
            action()
        except CheckError:
            return True
        return False

    linked = crate(files, link="cfiles/evil.c")
    cases.append(("a link under cfiles/ is refused", raises(lambda: run(linked, manifest(linked, vendored)))))
    cases.append(("a manifest without the release checksum is refused",
                  raises(lambda: parse_manifest('[meta]\nupstream_crate = "demo"\nupstream_version = "1"\n'))))
    cases.append(("a pin outside cfiles/ and include/ is refused",
                  raises(lambda: parse_manifest(manifest(good, {"src/lib.rs": b"x"})))))
    cases.append(("a traversing pin is refused",
                  raises(lambda: parse_manifest(manifest(good, {"cfiles/../../x": b"x"})))))
    cases.append(("a duplicate pin is refused",
                  raises(lambda: parse_manifest(manifest(good, vendored) + manifest(good, vendored).split("\n\n", 1)[1]))))
    cases.append(("something that is not an archive is refused",
                  raises(lambda: run(b"not a tarball", manifest(b"not a tarball", vendored)))))

    failed = [name for name, ok in cases if not ok]
    for name, ok in cases:
        print(f"  {'ok  ' if ok else 'FAIL'} {name}")
    print(f"selftest: {len(cases) - len(failed)} of {len(cases)} cases passed")
    return 1 if failed else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--crate", type=Path, help="path of the upstream .crate file to compare with")
    group.add_argument("--download", action="store_true", help="fetch the release from static.crates.io")
    group.add_argument("--selftest", action="store_true", help="run the built-in cases and exit")
    args = parser.parse_args()
    if args.selftest:
        return selftest()

    try:
        meta, pins = parse_manifest((CRATE_DIR / "VENDOR.toml").read_text(encoding="utf-8"))
        if args.download:
            data, source = download_crate(meta)
        else:
            path = args.crate or cached_crate(meta)
            if path is None:
                raise CheckError("no cached copy of the release was found; pass --crate FILE or --download")
            if path.stat().st_size > MAX_CRATE_BYTES:
                raise CheckError("the release file is implausibly large")
            data, source = path.read_bytes(), str(path)
        problems = compare(meta, pins, data, CRATE_DIR)
    except (CheckError, OSError) as error:
        print(f"cannot check: {error}", file=sys.stderr)
        return 2

    release = f"{meta['upstream_crate']} {meta['upstream_version']}"
    print(f"upstream release: {release} (sha256 {meta['upstream_crate_sha256']})")
    print(f"read from: {source}")
    if problems:
        for problem in problems:
            print(f"DIFFERENT: {problem}")
        print(f"{len(problems)} difference(s) between the vendored sources and {release}")
        return 1
    print(f"identical: {len(pins)} of {len(pins)} vendored files match {release}, on disk and in VENDOR.toml")
    return 0


if __name__ == "__main__":
    sys.exit(main())
