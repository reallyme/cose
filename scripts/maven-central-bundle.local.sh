#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set +x
set -euo pipefail
umask 077

fail() {
  printf 'Maven Central bundle failed: %s\n' "$1" >&2
  exit 1
}

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly repo_root
readonly release_repo=github.com/reallyme/cose
readonly preflight_workflow=kotlin-android-package-preflight.yml

case "$#" in
  0)
    current_version="$(sed -n 's/^version = "\([^"]*\)"$/\1/p' "$repo_root/packages/kotlin/build.gradle.kts")"
    version="${MAVEN_RELEASE_VERSION:-$current_version}"
    ;;
  2)
    version="$1"
    [[ "$2" =~ ^[a-f0-9]{40}$ ]] || fail "select a full source SHA from Maven preflight"
    ;;
  *) fail "usage: ./scripts/maven-central-bundle.local.sh [VERSION SOURCE_SHA]" ;;
esac
readonly version
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
  fail "select a stable release version"

# Keep the passphrase out of child environments. Only GPG receives it on stdin.
export -n signing_key signing_passphrase
readonly signing_key="${MAVEN_SIGNING_KEY_ID:-}" signing_passphrase="${MAVEN_SIGNING_PASSWORD:-}"
unset MAVEN_SIGNING_KEY_ID MAVEN_SIGNING_KEY MAVEN_SIGNING_PASSWORD
[[ "$signing_key" =~ ^([[:xdigit:]]{16}|[[:xdigit:]]{40}|[[:xdigit:]]{64})$ ]] ||
  fail "set MAVEN_SIGNING_KEY_ID to a GPG long key ID or fingerprint"
[[ -n "$signing_passphrase" ]] || fail "load MAVEN_SIGNING_PASSWORD before signing"

for tool in gh git gpg jar node zip; do
  command -v "$tool" >/dev/null || fail "$tool is required"
done

preflight_args=(--repo "$release_repo" --workflow "$preflight_workflow"
  --branch main --event workflow_dispatch --status success --limit 100)
if [[ "$#" -eq 2 ]]; then
  preflight_args+=(--commit "$2")
fi
source_sha="$(gh run list "${preflight_args[@]}" --json displayTitle,headSha \
  --jq "map(select(.displayTitle == (\"Preflight maven $version \" + .headSha))) | .[0].headSha // empty")" ||
  fail "could not look up Maven preflights on GitHub"
[[ -n "$source_sha" ]] || fail "no matching successful Maven preflight found for $version on main"
readonly source_sha
[[ "$source_sha" =~ ^[a-f0-9]{40}$ ]] || fail "select a full source SHA from Maven preflight"
if [[ "$#" -eq 2 && "$source_sha" != "$2" ]]; then
  fail "GitHub returned a different Maven preflight source"
fi

output_dir="${MAVEN_CENTRAL_OUTPUT_DIR:-"${MAVEN_CENTRAL_WORK_DIR:-"$repo_root/build/maven-central-upload"}/out"}"
[[ "$output_dir" == /* ]] || fail "MAVEN_CENTRAL_OUTPUT_DIR must be absolute"
mkdir -p -- "$output_dir"
output_dir="$(cd -- "$output_dir" && pwd -P)"
[[ "$output_dir" != / && "$output_dir" != "$repo_root" ]] ||
  fail "select a dedicated output directory for the Maven bundles"

# Build and sign in private staging on the same filesystem as the final ZIP.
# Only this invocation's staging may be removed.
scratch="$(mktemp -d "$output_dir/.maven-bundle.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
readonly repository="$scratch/repository" payload="$scratch/files" source="$scratch/source"
mkdir -- "$repository"

# Preflight artifacts belong to the reviewed commit. Use its tracked verifier
# and policy files from a private checkout so local development edits cannot
# affect which artifacts get signed.
git clone --quiet --no-checkout --no-tags --single-branch --branch main -- "https://$release_repo.git" "$source" ||
  fail "could not fetch the COSE main branch from GitHub"
git -C "$source" merge-base --is-ancestor "$source_sha" HEAD ||
  fail "the selected Maven preflight source is not on COSE main"
git -C "$source" checkout --quiet --detach "$source_sha" ||
  fail "could not check out the Maven preflight source"
readonly adapter="$source/scripts/stage-maven-central-bundle.sh"
if ! git -C "$source" ls-files --error-unmatch -- scripts/stage-maven-central-bundle.sh >/dev/null 2>&1 ||
   [[ ! -f "$adapter" || ! -x "$adapter" || -L "$adapter" ]]; then
  fail "the selected Maven preflight source has no executable staging adapter"
fi
bash -e -o pipefail "$adapter" "$version" "$source_sha" "$repository" >&2
[[ -d "$repository" && ! -L "$repository" ]] || fail "the adapter must preserve the staging directory"
special="$(find "$repository" -mindepth 1 ! -type f ! -type d -print -quit)"
[[ -z "$special" ]] || fail "the staging tree must contain only regular files and directories"
find "$repository" -type f -print0 >"$payload"
[[ -s "$payload" ]] || fail "the adapter did not stage a Maven publication"

has_pom=false
while IFS= read -r -d '' artifact; do
  path="${artifact#"$repository/"}"
  if [[ ! "$path" =~ ^([a-zA-Z0-9_-][a-zA-Z0-9_.-]*/){3,}[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$ ||
        "${artifact%/*}" != */"$version" ]]; then
    fail "every staged file must belong to the selected version in Maven repository layout"
  fi
  case "$path" in
    */maven-metadata.xml*|*.asc|*.md5|*.sha1|*.sha256|*.sha512)
      fail "stage unsigned publication files without local repository metadata or checksum sidecars" ;;
    *.pom) has_pom=true ;;
  esac
done <"$payload"
[[ "$has_pom" == true ]] || fail "the staged publication must include a POM"

while IFS= read -r -d '' artifact; do
  # Pipe via printf instead of a bash here-string so macOS Bash 3.2 never writes
  # the signing passphrase to a temporary file on disk.
  printf '%s' "$signing_passphrase" | gpg --batch --no-tty --pinentry-mode loopback \
    --passphrase-fd 0 --local-user "$signing_key" --armor --detach-sign \
    --output "$artifact.asc" "$artifact" || fail "could not sign a staged Maven file"
done <"$payload"

while IFS= read -r -d '' artifact; do
  gpg --batch --no-tty --no-auto-key-retrieve --verify "$artifact.asc" "$artifact" ||
    fail "a Maven bundle signature failed verification"
done <"$payload"

node --input-type=module - "$payload" <<'NODE'
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";

try {
  const entries = (await readFile(process.argv[2], "utf8")).split("\0").filter(Boolean);
  for (const entry of entries) {
    for (const path of [entry, `${entry}.asc`]) {
      const hashes = new Map(["md5", "sha1", "sha256", "sha512"].map(
        (algorithm) => [algorithm, createHash(algorithm)],
      ));
      for await (const chunk of createReadStream(path)) {
        for (const hash of hashes.values()) hash.update(chunk);
      }
      for (const [algorithm, hash] of hashes) {
        await writeFile(`${path}.${algorithm}`, `${hash.digest("hex")}\n`, { flag: "wx" });
      }
    }
  }
} catch {
  console.error("Maven Central bundle failed: could not write publication checksums");
  process.exitCode = 1;
}
NODE

archive="$scratch/bundle.zip"
(cd -- "$repository" && COPYFILE_DISABLE=1 zip -X -q -r "$archive" .) ||
  fail "could not create the Maven Central ZIP"
[[ -s "$archive" ]] || fail "the completed Maven Central ZIP is empty"

# A hard link publishes a complete archive and fails if its destination
# exists. Concurrent runs can choose different filenames without clobbering.
node --input-type=module - "$archive" "$output_dir/reallyme-maven-central-$version" <<'NODE'
import { linkSync } from "node:fs";

const [archive, stem] = process.argv.slice(2);
const maxNames = 1000;
let saved = false;
for (let attempt = 1; attempt <= maxNames; attempt += 1) {
  const destination = attempt === 1 ? `${stem}.zip` : `${stem}-${attempt}.zip`;
  try {
    linkSync(archive, destination);
    process.stdout.write(`${destination}\n`);
    saved = true;
    break;
  } catch (error) {
    if (error?.code !== "EEXIST") break;
  }
}
if (!saved) {
  console.error("Maven Central bundle failed: could not save the completed ZIP without overwriting an existing file");
  process.exitCode = 1;
}
NODE
