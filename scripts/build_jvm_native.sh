#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"
if [[ $# -ne 1 || "$1" != /* ]]; then
  printf 'Provide an absolute directory for the JVM native resources.\n' >&2
  exit 2
fi
host="${COSE_JVM_TARGET:-$(rustc -vV | awk '/^host: / { print $2 }')}"
case "$host" in
  aarch64-apple-darwin) platform=macos-aarch64 ;;
  x86_64-apple-darwin) platform=macos-x86_64 ;;
  aarch64-unknown-linux-gnu) platform=linux-aarch64 ;;
  x86_64-unknown-linux-gnu) platform=linux-x86_64 ;;
  *) printf 'The current Rust host has no supported JVM artifact.\n' >&2; exit 2 ;;
esac
case "$platform" in
  macos-*)
    filename=libreallyme_cose_ffi.dylib
    export MACOSX_DEPLOYMENT_TARGET=12.0
    ;;
  linux-*) filename=libreallyme_cose_ffi.so ;;
esac
cargo_target="${CARGO_TARGET_DIR:-$PWD/target}"
[[ "$cargo_target" == /* ]] || cargo_target="$PWD/$cargo_target"
cargo build --locked --profile release-mobile -p reallyme-cose-ffi --features jvm-jni --target "$host" --target-dir "$cargo_target"
root="$1/me/really/cose/native"
mkdir -p "$root"
stage=$(mktemp -d "$root/.stage.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
cp "$cargo_target/$host/release-mobile/$filename" "$stage/$filename"
checksum=$(shasum -a 256 "$stage/$filename" | cut -d' ' -f1)
size=$(wc -c < "$stage/$filename" | tr -d '[:space:]')
printf '%s %s\n' "$checksum" "$size" > "$stage/$filename.sha256"
mkdir -p "$root/$platform"
mv -f "$stage/$filename" "$stage/$filename.sha256" "$root/$platform/"
