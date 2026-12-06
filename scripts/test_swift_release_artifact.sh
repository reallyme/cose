#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

cd "$(cd "$(dirname "$0")/.." && pwd)"
archive="$PWD/build/swift/ReallyMeCoseFFI.xcframework.zip"
sidecar="$PWD/build/swift/ReallyMeCoseFFI.xcframework.checksum"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
checksum=$(cat "$sidecar")

# Consume the same archive that will be promoted, from a fresh package checkout.
cp Package.swift "$stage/"
mkdir -p "$stage/packages" "$stage/build/swift" "$stage/vectors"
cp -R packages/swift "$stage/packages/"
cp vectors/{mobile-es256.txt,cose-sign1-pq.json} "$stage/vectors/"
mkdir -p "$stage/scripts"
cp scripts/prepare_swift_binary_manifest.mjs "$stage/scripts/"
node "$stage/scripts/prepare_swift_binary_manifest.mjs" "$RELEASE_VERSION" "$checksum"
node scripts/verify_swift_release_artifact.mjs "$archive" "$sidecar" "$stage/Package.swift" "$RELEASE_VERSION"
ditto -x -k "$archive" "$stage/build/swift"
codesign --verify --strict "$stage/build/swift/ReallyMeCoseFFI.xcframework"
node "$stage/scripts/prepare_swift_binary_manifest.mjs" "$RELEASE_VERSION" "$checksum" \
  --local-artifact-path build/swift/ReallyMeCoseFFI.xcframework
swift test --package-path "$stage"

consumer="$stage/consumer"
mkdir -p "$consumer/Sources"
cp packages/swift/Tests/Fixtures/Consumer/ConsumerPackage.swift "$consumer/Package.swift"
cp packages/swift/Tests/Fixtures/Consumer/main.swift "$consumer/Sources/"

# Use the same independent binary target as Codec's consumer gate. Its
# top-level module map exercises SwiftPM's shared include-directory layout.
if [[ $# == 0 ]]; then
  other_archive="$stage/CSecp256k1.xcframework.zip"
  other_checksum=bfe8cbeb8ffc7b2c7ee88392db2c0ee7f9bebc6f082fb6ec706e95d1ec006781
  curl --fail --show-error --silent --location --retry 3 --max-time 120 \
    --output "$other_archive" https://github.com/reallyme/CSecp256k1/releases/download/0.1.0/CSecp256k1.xcframework.zip
elif [[ $# == 2 ]]; then
  other_archive="$1"
  other_checksum="$2"
else
  printf 'usage: %s [<second-xcframework-zip> <sha256>]\n' "$0" >&2
  exit 2
fi
[[ "$other_checksum" =~ ^[a-f0-9]{64}$ ]]
test "$(swift package compute-checksum "$other_archive")" = "$other_checksum"
ditto -x -k "$other_archive" "$consumer"
swift run --package-path "$consumer" CoseConsumer "$stage/vectors/mobile-es256.txt"

simulator_sdk=$(xcrun --sdk iphonesimulator --show-sdk-path)
for arch in arm64 x86_64; do
  swift build --package-path "$consumer" --scratch-path "$stage/.build/simulator-$arch" \
    --triple "$arch-apple-ios16.0-simulator" --sdk "$simulator_sdk" --product CoseConsumer
done
device_sdk=$(xcrun --sdk iphoneos --show-sdk-path)
swift build --package-path "$consumer" --scratch-path "$stage/.build/device-arm64" \
  --triple arm64-apple-ios16.0 --sdk "$device_sdk" --product CoseConsumer
