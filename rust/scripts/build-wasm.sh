#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
OUT_DIR=${1:-"$ROOT/web/wasm"}
if ! command -v wasm-opt >/dev/null 2>&1; then
  echo "error: wasm-opt (binaryen) is required for the release WASM build" >&2
  exit 1
fi
mkdir -p "$OUT_DIR"
RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$ROOT=. --remap-path-prefix=$HOME/.cargo/registry/src=registry --remap-path-prefix=$HOME=~" \
cargo build --manifest-path "$ROOT/rust/Cargo.toml" -p xipher-wasm \
  --target wasm32-unknown-unknown --profile wasm --locked
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
wasm-bindgen --target no-modules --out-name xipher --no-typescript \
  --remove-name-section --remove-producers-section \
  --out-dir "$TMP" \
  "$ROOT/rust/target/wasm32-unknown-unknown/wasm/xipher_wasm.wasm"
wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int --strip-debug --strip-dwarf --strip-producers --strip-target-features \
  -o "$TMP/xipher.opt.wasm" "$TMP/xipher_bg.wasm"
cp "$TMP/xipher.opt.wasm" "$OUT_DIR/xipher.wasm"
cat "$TMP/xipher.js" "$ROOT/rust/crates/xipher-wasm/loader.js" > "$OUT_DIR/xipher.js"
