#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

cd "$(cd "$(dirname "$0")/.." && pwd)"
output="$PWD/build/android"
ndk="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [[ -z "$ndk" ]]; then
  printf 'Set ANDROID_NDK_HOME to the installed Android NDK directory.\n' >&2
  exit 2
fi
readelf_tools=("$ndk"/toolchains/llvm/prebuilt/*/bin/llvm-readelf)
if [[ ${#readelf_tools[@]} != 1 || ! -x "${readelf_tools[0]}" ]]; then
  printf 'Could not identify the NDK llvm-readelf.\n' >&2
  exit 1
fi
export ANDROID_NDK_HOME="$ndk"
mkdir -p "$output"
stage=$(mktemp -d "$output/.jni.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT

cargo ndk --target arm64-v8a --target armeabi-v7a --target x86 --target x86_64 \
  --platform 31 --output-dir "$stage/jniLibs" build --locked --profile release-mobile \
  -p reallyme-cose-ffi --features jvm-jni

for abi in arm64-v8a armeabi-v7a x86 x86_64; do
  test -s "$stage/jniLibs/$abi/libreallyme_cose_ffi.so"
done
for abi in arm64-v8a x86_64; do
  segments=$("${readelf_tools[0]}" -lW "$stage/jniLibs/$abi/libreallyme_cose_ffi.so" | awk '$1 == "LOAD" { print $NF }')
  test -n "$segments"
  while read -r alignment; do
    if [[ ! "$alignment" =~ ^0x[0-9a-fA-F]+$ ]] || (( alignment < 16384 )); then
      printf '%s has a load segment aligned below 16 KiB.\n' "$abi" >&2
      exit 1
    fi
  done <<<"$segments"
done
if [[ -d "$output/jniLibs" ]]; then
  mv "$output/jniLibs" "$stage/previous"
fi
mv "$stage/jniLibs" "$output/"
