#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

cd "$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$#" -lt 2 || "$#" -gt 3 ]]; then
  printf 'usage: %s <version> <absolute-maven-repository> [STRONGBOX|TRUSTED_EXECUTION_ENVIRONMENT]\n' "$0" >&2
  exit 2
fi
if [[ ! "$1" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ || "$2" != /* || ! -d "$2" ]]; then
  printf 'Provide a stable version and an absolute Maven repository directory.\n' >&2
  exit 2
fi
arguments=()
if [[ $# == 3 ]]; then
  case "$3" in
    STRONGBOX|TRUSTED_EXECUTION_ENVIRONMENT) arguments+=(-e protection "$3") ;;
    *) printf 'Unrecognized Android hardware protection.\n' >&2; exit 2 ;;
  esac
fi
mkdir -p build/android/fixture
cp vectors/{mobile-es256.txt,cose-sign1-pq.json} build/android/fixture/
packages/kotlin-android/consumer/gradlew --no-daemon -p packages/kotlin-android/consumer ktlintCheck assembleRelease \
  "-PcoseVersion=$1" "-PcoseMavenRepository=$2" "-PcoseFixtureDir=$PWD/build/android/fixture"
adb="${ANDROID_HOME:?}/platform-tools/adb"
serial=$("$adb" get-serialno)
[[ "$serial" =~ ^[a-zA-Z0-9:._-]+$ && "$serial" != unknown ]]
adb_cmd=("$adb" -s "$serial")
"${adb_cmd[@]}" install -r packages/kotlin-android/consumer/build/outputs/apk/release/reallyme-cose-android-consumer-release.apk
result=$("${adb_cmd[@]}" shell am instrument -w -r "${arguments[@]}" me.really.cose.consumer/.ConsumerTest)
printf '%s\n' "$result"
grep -Fxq 'INSTRUMENTATION_RESULT: cose=PASS' <<<"$result"
grep -Fxq 'INSTRUMENTATION_CODE: -1' <<<"$result"
