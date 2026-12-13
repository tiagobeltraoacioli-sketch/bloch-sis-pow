# Fixtures of the mesh handshake tests

## `acvp-mlkem-encapsulation-key-check.txt`

NIST's sample vectors for the encapsulation-key check of ML-KEM (FIPS 203
section 7.2, the modulus check): ten keys for ML-KEM-768 and ten for
ML-KEM-1024, five valid and five with one coefficient that is not below
q = 3329 in each set. The verdicts are NIST's; none was produced by the code
under test.

| | |
|---|---|
| Source repository | <https://github.com/usnistgov/ACVP-Server> |
| Commit | `975de31eb83d87039ec88934fdc47d8c312b892d` |
| File | `gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json` |
| Size and SHA-256 of that file | 1,465,634 bytes, `a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f` |
| Downloaded | 2026-12-11, from `raw.githubusercontent.com` at the commit above, unmodified |
| Extract | `extract-acvp-mlkem-key-check.py` (this directory), which checks the SHA-256 above before reading |
| Fixture | 56,767 bytes, 20 cases |
| SHA-256 of the fixture | `d1d8e4933bdff647a91944bc181f52a0320214c5f3bc00bc484d81d7bbbbbfb3` |
| SHA3-256 of the fixture (pinned by the test) | `a56ba2709b1b109ea101d540a6ee8d0ac92deab06025f3febc333006f938ac6c` |

What the extraction does, and nothing else: keeps the test groups whose
`function` is `encapsulationKeyCheck` for the two parameter sets, lower-cases
the hex of `ek`, writes `testPassed` as `valid` or `invalid`, and replaces the
spaces of `reason` by underscores. The node crate has no JSON parser among its
dependencies, so the fixture is one case per line.

Cross-check made when the fixture was created: the twenty keys and verdicts
are identical to those of a second extraction of the same NIST file, made
separately with a different script.

Tests that read it (`crates/bloch-pos-node/src/mesh_pq.rs`):
`nist_acvp_encapsulation_key_check_vectors_get_nists_verdict`.

Boundary. These vectors exercise the key check only. They are not an ACVP
certification of the ML-KEM implementation the node links, and they say
nothing about key generation, encapsulation or decapsulation.

Regenerating:

```sh
python3 crates/bloch-pos-node/tests/fixtures/mesh/extract-acvp-mlkem-key-check.py \
  <path to internalProjection.json> \
  crates/bloch-pos-node/tests/fixtures/mesh/acvp-mlkem-encapsulation-key-check.txt
```
