// SPDX-License-Identifier: AGPL-3.0-or-later

//! Release-baked weak-subjectivity checkpoint (cargo feature
//! `ws-release-anchor`; see `ws_boot::compiled_release_anchor`).
//!
//! The constant is the hex of the 154 canonical checkpoint bytes that
//! `bloch-pos ws-checkpoint --release-anchor` writes (`<prefix>.bin`), with
//! the reserved signer-set id `u32::MAX - 1`. Empty means "this release bakes
//! no checkpoint". The file is a `.rs` file on purpose: it is inside the
//! binary's source digest (build_source_digest.rs), so the reported
//! source-digest binds the anchor a release bakes.
//!
//! Re-baking at a release freeze: docs/WS-RELEASE-ANCHOR.md.

/// Hex of the canonical checkpoint bytes, or empty.
///
/// Maintenance release candidate (2026-12-13 11:54 UTC): mainnet epoch 10941, boundary
/// slot 350111, block 3b6f3f211e9f3e5a60660f71f1fa63910ea4d048958b0094b6a66d1297df30fe,
/// state 003a805be6f9f795d8b688ee786832a06acac925ff3af9b2206a305a5d122449,
/// issued_at 1797162894, ws digest e7cd41957033b29169bc247571ebb52e2225c098f7cc67d4b1857568f73ebf7a.
/// Minted with `ws-checkpoint --release-anchor` from 80.240.16.185:8080,
/// 199.247.22.8:8080 and 139.180.173.231:8080, which agreed (finalized 10941).
/// SHA-256 of the 154 bytes: 8b6e42f9a39e97e5edfa61d8be1fe1b2d76c3663e4be9f01de1d64b56227f815.
/// Fresh installs refuse it from wall epoch 12957 (2027-01-04 20:43 UTC).
/// It replaces the anchor of epoch 8742 (minted 2026-11-19), which fresh installs
/// refuse from wall epoch 10758 (2026-12-11 10:19 UTC).
pub const RELEASE_ANCHOR_HEX: &str = "0100f47d3e499953da73a2794e190b1c551a787f39d6486a288f40b69ecc361281d5a893e415bd2a0000000000003b6f3f211e9f3e5a60660f71f1fa63910ea4d048958b0094b6a66d1297df30fe003a805be6f9f795d8b688ee786832a06acac925ff3af9b2206a305a5d12244900000000000000000000000000000000000000000000000000000000000000008e871e6b00000000feffffff";
