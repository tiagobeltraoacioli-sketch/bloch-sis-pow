#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Extract NIST's ML-KEM encapsulation-key-check cases into a line-based fixture.

Usage: extract-acvp-mlkem-key-check.py <internalProjection.json> <output.txt>

The input is the unmodified file
`gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json` of
NIST's ACVP-Server repository at the pinned commit below. Its SHA-256 is
checked before anything is read. The output keeps the test groups whose
`function` is `encapsulationKeyCheck` for ML-KEM-768 and ML-KEM-1024 (ten
keys each: the modulus check of FIPS 203 section 7.2), one case per line:

    <parameter set> <tcId> <valid|invalid> <reason, spaces as underscores> <ek, lower-case hex>

Nothing is computed here: the verdict is NIST's `testPassed`, the key is
NIST's `ek` with its hex lower-cased. The node crate has no JSON parser among
its dependencies, which is why the fixture is line-based.
"""
import hashlib
import json
import sys
from pathlib import Path

COMMIT = "975de31eb83d87039ec88934fdc47d8c312b892d"
SOURCE = "gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json"
SOURCE_SHA256 = "a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f"
PARAMETER_SETS = {"ML-KEM-768": 1184, "ML-KEM-1024": 1568}


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    raw = Path(sys.argv[1]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != SOURCE_SHA256:
        raise SystemExit("the input is not the reviewed ACVP file (SHA-256 differs)")
    doc = json.loads(raw)
    if (doc["algorithm"], doc["revision"], doc["mode"]) != ("ML-KEM", "FIPS203", "encapDecap"):
        raise SystemExit("unexpected ACVP header")
    lines = [
        "# NIST ACVP sample vectors: ML-KEM encapsulation key check (FIPS 203 section 7.2, modulus check).",
        f"# Source: https://github.com/usnistgov/ACVP-Server commit {COMMIT}",
        f"#         {SOURCE}",
        f"# Source SHA-256: {SOURCE_SHA256}",
        "# Extracted by extract-acvp-mlkem-key-check.py (same directory): the encapsulationKeyCheck groups of",
        "# ML-KEM-768 and ML-KEM-1024, hex lower-cased, nothing else changed and nothing computed.",
        "# Columns: parameter set, tcId, NIST verdict (testPassed), NIST reason, encapsulation key (hex).",
    ]
    for name, ek_len in PARAMETER_SETS.items():
        cases = []
        for group in doc["testGroups"]:
            if group["parameterSet"] != name or group["function"] != "encapsulationKeyCheck":
                continue
            for case in group["tests"]:
                ek = case["ek"].lower()
                if len(bytes.fromhex(ek)) != ek_len:
                    raise SystemExit(f"{name} tcId {case['tcId']}: unexpected key length")
                verdict = "valid" if case["testPassed"] is True else "invalid"
                reason = case["reason"].strip().replace(" ", "_")
                cases.append(f"{name} {case['tcId']} {verdict} {reason} {ek}")
        if len(cases) != 10:
            raise SystemExit(f"{name}: expected 10 key-check cases, found {len(cases)}")
        lines.extend(cases)
    Path(sys.argv[2]).write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
