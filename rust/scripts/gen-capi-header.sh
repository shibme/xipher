#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$ROOT/rust/crates/xipher-capi"
cbindgen --config cbindgen.toml --crate xipher-capi --output xipher.h
