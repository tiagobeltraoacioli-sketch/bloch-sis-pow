#!/bin/sh
# Reproducible build of bloch_slh_wallet_wasm.wasm (wasm32-wasip1, cdylib).
# Coordinates: the repository-pinned Rust (rust-toolchain.toml: 1.94.1,
# e408947bf 2026-03-25) and an official WASI SDK 33.0 (clang 22.1.0-wasi-sdk
# 4434dabb), --locked --offline against this workspace's Cargo.lock: the pair
# the production wallet core and the delegation and L2 deposit signers were
# built with. Both are checked below; a different toolchain is refused, not
# substituted.
#
# The build machine's paths are mapped to fixed names, so the artifact carries
# no home directory or account name and does not depend on where CARGO_HOME,
# the source tree or the target directory are:
#   $CARGO_HOME    -> /cargo
#   workspace root -> /bloch-sis-pow
set -eu
: "${WASI_SDK_ROOT:?Set WASI_SDK_ROOT to the extracted WASI SDK 33.0 directory}"
export CC_wasm32_wasip1="$WASI_SDK_ROOT/bin/clang"
export AR_wasm32_wasip1="$WASI_SDK_ROOT/bin/llvm-ar"
export WASI_SDK_DIR="$WASI_SDK_ROOT/share/wasi-sysroot"
test -x "$CC_wasm32_wasip1"
test -d "$WASI_SDK_DIR"
cd "$(dirname "$0")/../.."
ROOT="$(pwd -P)"
CARGO="${CARGO:-cargo}"

RUSTC_COMMIT=e408947bfd200af42db322daf0fadfe7e26d3bd1
WASI_CLANG="clang version 22.1.0-wasi-sdk (https://github.com/llvm/llvm-project 4434dabb69916856b824f68a64b029c67175e532)"
got_rustc="$(rustc -vV | awk '/^commit-hash/{print $2}')"
if [ "$got_rustc" != "$RUSTC_COMMIT" ]; then
  echo "build-wasi.sh: rustc commit is $got_rustc, expected $RUSTC_COMMIT (Rust 1.94.1)" >&2
  exit 1
fi
got_clang="$("$CC_wasm32_wasip1" --version | head -1)"
if [ "$got_clang" != "$WASI_CLANG" ]; then
  echo "build-wasi.sh: unexpected WASI SDK compiler: $got_clang" >&2
  exit 1
fi

CARGO_HOME_DIR="$(cd "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)"
# Ambient flags would change the bytes; the build defines its own.
export RUSTFLAGS="--remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$ROOT=/bloch-sis-pow"
unset CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS
export CFLAGS_wasm32_wasip1="-ffile-prefix-map=$CARGO_HOME_DIR=/cargo -ffile-prefix-map=$ROOT=/bloch-sis-pow"
"$CARGO" build --offline --locked -p bloch-slh-wallet-wasm --target wasm32-wasip1 --release
OUT="${CARGO_TARGET_DIR:-target}/wasm32-wasip1/release/bloch_slh_wallet_wasm.wasm"
# Fail closed if a home directory still leaks into the artifact.
if LC_ALL=C grep -a -q -e "/Users/" -e "/home/" -e "$CARGO_HOME_DIR" -e "$ROOT" "$OUT"; then
  echo "build-wasi.sh: the artifact still embeds a build-machine path" >&2
  exit 1
fi
shasum -a 256 "$OUT"
