#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

cd "$(cd "$(dirname "$0")/.." && pwd)"
output="$PWD/build/swift"
cargo_target="${CARGO_TARGET_DIR:-$PWD/target}"
[[ "$cargo_target" == /* ]] || cargo_target="$PWD/$cargo_target"
mkdir -p "$output"
stage=$(mktemp -d "$output/.xcframework.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
headers="$stage/headers"
# Swift Build stages binary target headers into a shared include directory.
# A module-specific path avoids colliding with another target's module map.
mkdir -p "$headers/ReallyMeCoseFFI"
cp crates/ffi/include/{ReallyMeCoseFFI.h,module.modulemap} "$headers/ReallyMeCoseFFI/"

if [[ "$#" == 1 && "$1" == --host-only ]]; then
  host=$(rustc -vV | awk '/^host: / { print $2 }')
  case "$host" in aarch64-apple-darwin|x86_64-apple-darwin) ;; *) exit 1 ;; esac
  cargo build --locked -p reallyme-cose-ffi --target "$host" --target-dir "$cargo_target"
  xcodebuild -create-xcframework -library "$cargo_target/$host/debug/libreallyme_cose_ffi.a" \
    -headers "$headers" -output "$stage/ReallyMeCoseFFI.xcframework"
elif [[ "$#" == 0 ]]; then
  export IPHONEOS_DEPLOYMENT_TARGET=15.0
  export MACOSX_DEPLOYMENT_TARGET=12.0
  cargo build --locked --profile release-mobile -p reallyme-cose-ffi --target-dir "$cargo_target" \
    --target aarch64-apple-darwin --target x86_64-apple-darwin --target aarch64-apple-ios \
    --target aarch64-apple-ios-sim --target x86_64-apple-ios
  library() { printf '%s\n' "$cargo_target/$1/release-mobile/libreallyme_cose_ffi.a"; }
  lipo -create "$(library aarch64-apple-darwin)" "$(library x86_64-apple-darwin)" -output "$stage/libcose-macos.a"
  lipo -create "$(library aarch64-apple-ios-sim)" "$(library x86_64-apple-ios)" -output "$stage/libcose-ios-simulator.a"
  xcodebuild -create-xcframework \
    -library "$stage/libcose-macos.a" -headers "$headers" \
    -library "$(library aarch64-apple-ios)" -headers "$headers" \
    -library "$stage/libcose-ios-simulator.a" -headers "$headers" \
    -output "$stage/ReallyMeCoseFFI.xcframework"
  signing_identity="${COSE_XCFRAMEWORK_SIGNING_IDENTITY:--}"
  signing_arguments=(--force --sign "$signing_identity")
  if [[ "$signing_identity" == "-" ]]; then
    signing_arguments+=(--timestamp=none)
  else
    signing_arguments+=(--timestamp)
  fi
  codesign "${signing_arguments[@]}" "$stage/ReallyMeCoseFFI.xcframework"
  codesign --verify --strict "$stage/ReallyMeCoseFFI.xcframework"
  (cd "$stage" && ditto -c -k --keepParent ReallyMeCoseFFI.xcframework ReallyMeCoseFFI.xcframework.zip)
  swift package compute-checksum "$stage/ReallyMeCoseFFI.xcframework.zip" >"$stage/ReallyMeCoseFFI.xcframework.checksum"
  mv -f "$stage/ReallyMeCoseFFI.xcframework.zip" "$stage/ReallyMeCoseFFI.xcframework.checksum" "$output/"
else
  printf 'usage: %s [--host-only]\n' "$0" >&2
  exit 2
fi

if [[ -d "$output/ReallyMeCoseFFI.xcframework" ]]; then
  mv "$output/ReallyMeCoseFFI.xcframework" "$stage/previous.xcframework"
fi
mv "$stage/ReallyMeCoseFFI.xcframework" "$output/"
