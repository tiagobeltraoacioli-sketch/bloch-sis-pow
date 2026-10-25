#!/bin/sh
# Reproducible build of bloch_slh_wallet_wasm.wasm (wasm32-wasip1).
# Coordinates: rustc 1.94.1 (e408947bf 2026), WASI SDK 33 (official release),
# --locked --offline against this workspace's Cargo.lock. Same coordinates as
# the production wallet core pinned in postern-wallet browser/core.js.
set -eu
: "${WASI_SDK_ROOT:?Set WASI_SDK_ROOT to the extracted WASI SDK 33 directory}"
export CC_wasm32_wasip1="$WASI_SDK_ROOT/bin/clang"
export AR_wasm32_wasip1="$WASI_SDK_ROOT/bin/llvm-ar"
export WASI_SDK_DIR="$WASI_SDK_ROOT/share/wasi-sysroot"
test -x "$CC_wasm32_wasip1"
test -d "$WASI_SDK_DIR"
cd "$(dirname "$0")/../.."
# Strip machine-specific paths from panic/debug strings so the bytes do not
# depend on where the tree or the toolchain is checked out.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$PWD=/bloch --remap-path-prefix=$HOME=/home"
"${CARGO:-cargo}" +1.94.1 build --offline --locked -p bloch-slh-wallet-wasm --target wasm32-wasip1 --release
shasum -a 256 "${CARGO_TARGET_DIR:-target}/wasm32-wasip1/release/bloch_slh_wallet_wasm.wasm"
