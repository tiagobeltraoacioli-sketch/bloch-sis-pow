# pqcrypto-internals — GroundState fork

Local fork based on `pqcrypto-internals` 0.2.11 (rustpq/pqcrypto), used through
the workspace path patch. It preserves the C randombytes entry point while
supporting deterministic wallet key generation from an existing ChaCha20 byte
stream. This wrapper is not a claim of direct FIPS 204 seed-to-key equivalence:
the supplied wallet seed first keys ChaCha, which supplies PQClean's entropy.

## Local modifications and provenance (CR-09)

The fork is **not** limited to `src/lib.rs`. This checkout contains:

- Rust randombytes overrides, scoped/legacy guards, failure handling and tests.
- Cargo metadata/dependency changes for the RNG and vendored-file tests.
- Build-script handling that excludes freestanding OpenBSD libc headers on
  WASI, where the sysroot supplies libc. Native builds retain their own paths.
- Local provenance documentation and a vendored-source hash manifest/test.

`VENDOR.toml` pins only the files under `cfiles/` and `include/`. Its test checks
file contents and the file set against this repository's recorded baseline.
The test alone does not prove equivalence to an upstream release: a commit
that changes a file and its pin together keeps it green. That comparison is a
separate step, `scripts/check-pqcrypto-internals-upstream.py`, which requires
the upstream `.crate` to hash to `[meta] upstream_crate_sha256` (the checksum
the crates.io index publishes for 0.2.11) and every pin to equal the same file
inside it. Run on 2026-12-01: all 23 pinned files are byte-identical to
upstream 0.2.11. Neither step covers `build.rs`, `Cargo.toml` or the Rust
sources, which are this fork's own, or establishes algorithm conformance; no
new cryptographic known-answer certification is claimed. See `NOTICE` for
attribution and licensing basis.

## Scoped deterministic generation (CR-08)

```rust,ignore
let (pk, sk) = pqcrypto_internals::with_seeded_rng_scope(&seed, || {
    pqcrypto_mldsa::mldsa65::keypair()
});
```

The closure API owns its cleanup guard. Normal return and Rust unwinding remove
its override and any nested legacy overrides, even if a nested guard is
forgotten or returned. An outer stream resumes at its prior position. Scope
cleanup identifies its entry rather than assuming stack length is unchanged.
The scope is synchronous: it does not cover later polling of a returned future.
Other threads are unaffected; no active override means OS entropy is used.

The manual guard is now a private implementation detail. The scoped API is the
only public deterministic-entropy entry point, so downstream callers cannot
forget a guard and leave the thread seeded. This is an intentional breaking
change for any external consumer of this internal fork; every workspace caller
was inventoried and migrated. Do not put signing operations under deterministic
key-generation scopes.

When a scope ends (return, unwind or thread exit) its generator is overwritten
before it is freed: `wipe_rng` stores a complete zero-seeded `ChaCha20Rng` over
the old value with a volatile write, so the key, the counter and the buffered
keystream block are gone (review of 2026-11-25; `rand_chacha` 0.9 itself offers
no erasure). The generator lives in one heap allocation for its whole life.
`seeded_rng_active()` reports whether a scope is active on the current thread;
the wallet's signing entry points use it to refuse to sign under a seed.

CR-08 remains **partial** in what that wipe cannot reach: the caller's own copy
of the seed, any stack temporary the generator is built in before it is moved
to the heap, and compiler copies. The wipe stores a valid value of the type, so
it assumes nothing about the type's layout, and the derivation stream is
unchanged. Aborts and forced termination do not execute scope destructors.

## Validation

Regressions cover scope return/unwinding, forgotten nested guards, returned
guards, outer-stream resumption, out-of-order removal and TLS destruction.
Existing first-party wallet derivation golden tests remain the compatibility
check for the unchanged byte stream; the vendor pin test is a separate source
integrity check.

## License

MIT OR Apache-2.0, as declared in the crate manifest.
