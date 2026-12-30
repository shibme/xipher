#!/usr/bin/env bash
# Sets up a Linux machine to build the macOS artifacts, so no Mac is needed.
#
# Downloads Apple's SDK, checks it against a pinned hash, and creates compiler
# commands that build and link for macOS using the system's clang and the LLD
# that ships with Rust. Prints the variables that cargo needs, one NAME=value
# per line, ready for GITHUB_ENV.
#
# Usage:
#   scripts/setup-macos-cross.sh <x86_64-apple-darwin|aarch64-apple-darwin> <install-dir>
set -euo pipefail

SDK="MacOSX11.3.sdk"
SDK_URL="https://github.com/phracker/MacOSX-SDKs/releases/download/11.3/$SDK.tar.xz"
SDK_SHA256="cd4f08a75577145b8f05245a2975f7c81401d75e9535dcffbb879ee1deefcbf4"

if [ $# -ne 2 ]; then
  echo "usage: $0 <x86_64-apple-darwin|aarch64-apple-darwin> <install-dir>" >&2
  exit 1
fi
target="$1"
mkdir -p "$2"
dir="$(cd "$2" && pwd)"

# Oldest macOS each build supports. Keep in sync with scripts/verify-macho.py.
case "$target" in
  x86_64-apple-darwin) min_macos="10.12" ;;
  aarch64-apple-darwin) min_macos="11.0" ;;
  *) echo "Unsupported macOS target: $target" >&2; exit 1 ;;
esac

if [ ! -d "$dir/$SDK" ]; then
  tmp="$(mktemp -d "$dir/tmp.XXXXXX")"
  trap 'rm -rf "$tmp"' EXIT
  curl -fsSL --retry 5 --retry-all-errors -o "$tmp/sdk.tar.xz" "$SDK_URL"
  echo "$SDK_SHA256  $tmp/sdk.tar.xz" | sha256sum -c - >&2
  tar -xJf "$tmp/sdk.tar.xz" -C "$tmp"
  mv "$tmp/$SDK" "$dir/$SDK"
fi

host="$(rustc -vV | sed -n 's/^host: //p')"
lld="$(rustc --print sysroot)/lib/rustlib/$host/bin/gcc-ld/ld64.lld"
[ -x "$lld" ] || { echo "Missing the LLD that ships with Rust: $lld" >&2; exit 1; }

for tool in clang clang++; do
  command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
  cat > "$dir/$target-$tool" <<EOF
#!/bin/sh
exec $tool --target=$target -fuse-ld=lld --ld-path="$lld" -Wno-unused-command-line-argument "\$@"
EOF
  chmod +x "$dir/$target-$tool"
done

name="${target//-/_}"
cat <<EOF
SDKROOT=$dir/$SDK
MACOSX_DEPLOYMENT_TARGET=$min_macos
CC_$name=$dir/$target-clang
CXX_$name=$dir/$target-clang++
CARGO_TARGET_$(printf '%s' "$name" | tr '[:lower:]' '[:upper:]')_LINKER=$dir/$target-clang
EOF
