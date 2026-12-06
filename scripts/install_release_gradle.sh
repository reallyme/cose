#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail
root="${RUNNER_TEMP:?}"
archive="$root/gradle-9.9.3-bin.zip"
curl --fail --silent --show-error --location --retry 3 --max-time 300 \
  https://services.gradle.org/distributions/gradle-9.9.3-bin.zip --output "$archive"
printf '%s  %s\n' 4f2135b741f272acc88c168a52202a0a63fceee0cd61ee753da79694cd2b1e4b "$archive" | shasum -a 256 -c
unzip -q "$archive" -d "$root"
printf '%s\n' "$root/gradle-9.9.3/bin" >>"${GITHUB_PATH:?}"
