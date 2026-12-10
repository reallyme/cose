// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { downloadPublication } from "./stage_maven_central_bundle.mjs";
import { MavenPublicationError, publicationLayout, stageMavenPublications } from "./stage_maven_publications.mjs";

const version = "1.2.3";
const sha = "a".repeat(40);
const writeZip = `
import json, sys, warnings, zipfile
with warnings.catch_warnings():
    warnings.filterwarnings("ignore", message="Duplicate name:.*", category=UserWarning)
    with zipfile.ZipFile(sys.argv[1], "w") as archive:
        for entry in json.loads(sys.argv[2]):
            archive.writestr(entry, entry)
`;

test("Maven staging verifies retained archive bytes and copies only versioned publications", async (t) => {
  const scratch = mkdtempSync(join(tmpdir(), "cose-maven-staging-test-"));
  const originalPath = process.env.PATH;
  const originalArchive = process.env.COSE_TEST_ARTIFACT_ZIP;
  t.after(() => {
    if (originalPath === undefined) delete process.env.PATH;
    else process.env.PATH = originalPath;
    if (originalArchive === undefined) delete process.env.COSE_TEST_ARTIFACT_ZIP;
    else process.env.COSE_TEST_ARTIFACT_ZIP = originalArchive;
    rmSync(scratch, { recursive: true, force: true });
  });
  const bin = join(scratch, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "gh"), `#!/bin/sh
set -eu
test "$#" -eq 5
test "$5" = "repos/reallyme/cose/actions/artifacts/42/zip"
exec cat "$COSE_TEST_ARTIFACT_ZIP"
`, { mode: 0o700 });
  process.env.PATH = [bin, originalPath].filter(Boolean).join(delimiter);
  const archive = join(scratch, "fixture.zip");
  process.env.COSE_TEST_ARTIFACT_ZIP = archive;
  const publications = publicationLayout(version, sha);
  const android = publications[1];
  const androidEntries = android.files.map(({ source }) => source);
  const createArtifact = (entries) => {
    rmSync(archive, { force: true });
    execFileSync("python3", ["-c", writeZip, archive, JSON.stringify(entries)]);
    return { id: 42, digest: `sha256:${createHash("sha256").update(readFileSync(archive)).digest("hex")}` };
  };
  const newDirectory = (name) => {
    const directory = join(scratch, name);
    mkdirSync(directory);
    return directory;
  };

  const packages = newDirectory("packages");
  for (const publication of publications) {
    const entries = publication.files.map(({ source }) => source);
    const artifact = createArtifact([...entries, "sha256.json", "repository/maven-metadata.xml"]);
    await downloadPublication({ ...publication, artifact }, packages);
    assert.equal(existsSync(join(packages, publication.name, "sha256.json")), false);
  }
  const destination = newDirectory("destination");
  stageMavenPublications(packages, version, sha, destination);
  for (const { files } of publications) {
    for (const { source, target } of files) {
      assert.equal(readFileSync(join(destination, target), "utf8"), source);
    }
  }

  const correctDigest = createArtifact(androidEntries);
  createArtifact([...androidEntries, "changed"]);
  await assert.rejects(
    downloadPublication({ ...android, artifact: correctDigest }, newDirectory("wrong-digest")),
    (error) => error instanceof MavenPublicationError && /digest does not match preflight/u.test(error.message),
  );

  const missing = createArtifact(androidEntries.slice(1));
  await assert.rejects(
    downloadPublication({ ...android, artifact: missing }, newDirectory("missing-entry")),
    { message: /missing or duplicate entry/u },
  );

  const duplicate = createArtifact([...androidEntries, androidEntries[0]]);
  await assert.rejects(
    downloadPublication({ ...android, artifact: duplicate }, newDirectory("duplicate-entry")),
    { message: /missing or duplicate entry/u },
  );

  assert.throws(() => publicationLayout(`v${version}`, sha), MavenPublicationError);
  assert.throws(() => publicationLayout(version, sha.slice(1)), MavenPublicationError);
});

test("the local bundle selects a preflight and stages it from a clean checkout", (t) => {
  const scratch = mkdtempSync(join(tmpdir(), "cose-maven-bundle-test-"));
  t.after(() => rmSync(scratch, { recursive: true, force: true }));
  const root = fileURLToPath(new URL("../", import.meta.url));
  const origin = join(scratch, "origin");
  const caller = join(scratch, "caller");
  const output = join(scratch, "out");
  const bin = join(scratch, "bin");
  const git = (cwd, ...args) => execFileSync("git", args, { cwd, encoding: "utf8" }).trim();
  git(scratch, "init", "--quiet", "--bare", "--initial-branch=main", origin);
  git(origin, "fetch", "--quiet", "--depth=1", "--no-tags", root, "HEAD:refs/heads/main");
  git(scratch, "clone", "--quiet", "--no-local", origin, caller);
  const candidate = git(caller, "rev-parse", "HEAD");
  const script = join(caller, "scripts/maven-central-bundle.local.sh");
  writeFileSync(script, readFileSync(new URL("./maven-central-bundle.local.sh", import.meta.url)));
  writeFileSync(join(caller, "packages/kotlin/build.gradle.kts"), `version = "${version}"\n`);
  const dirty = git(caller, "status", "--porcelain");
  assert.match(dirty, /packages\/kotlin\/build\.gradle\.kts/u);

  mkdirSync(bin);
  writeFileSync(join(bin, "gh"), `#!/bin/sh
set -e
test "$1 $2" = "run list"
test "$3 $4" = "--repo github.com/reallyme/cose"
test "$5 $6" = "--workflow kotlin-android-package-preflight.yml"
test -z "$MAVEN_SIGNING_PASSWORD$MAVEN_SIGNING_KEY_ID"
printf '%s\n' "$COSE_TEST_PREFLIGHT_SOURCE"
`, { mode: 0o700 });
  writeFileSync(join(bin, "bash"), `#!/bin/sh
set -eu
test "$1 $2 $3" = "-e -o pipefail"
test -x "$4"
source=$(cd "$(dirname "$4")/.." && pwd -P)
test "$source" != "$COSE_TEST_CALLER"
test "$(git -C "$source" rev-parse HEAD)" = "$6"
test -z "$(git -C "$source" status --porcelain)"
test "$5" = "${version}"
test -d "$7"
printf '%s\n' "Verified the staging checkout" >&2
exit 73
`, { mode: 0o700 });
  writeFileSync(join(bin, "gpg"), "#!/bin/sh\nexit 99\n", { mode: 0o700 });
  const run = (args, selected = candidate) => spawnSync("/bin/bash", [script, ...args], {
    cwd: caller,
    encoding: "utf8",
    env: {
      ...process.env,
      PATH: [bin, process.env.PATH].filter(Boolean).join(delimiter),
      GIT_CONFIG_COUNT: "1",
      GIT_CONFIG_KEY_0: `url.${origin}.insteadOf`,
      GIT_CONFIG_VALUE_0: "https://github.com/reallyme/cose.git",
      COSE_TEST_PREFLIGHT_SOURCE: selected,
      COSE_TEST_CALLER: caller,
      MAVEN_RELEASE_VERSION: "",
      MAVEN_SIGNING_KEY_ID: "A".repeat(16),
      MAVEN_SIGNING_PASSWORD: "bundle test fixture",
      MAVEN_CENTRAL_OUTPUT_DIR: output,
    },
  });
  for (const args of [[], [version, candidate]]) {
    const result = run(args);
    assert.equal(result.status, 73, result.stderr);
    assert.match(result.stderr, /Verified the staging checkout/u);
    assert.deepEqual(readdirSync(output), []);
  }
  assert.match(run([], "").stderr, /no matching successful Maven preflight found/u);
  const otherSha = candidate === sha ? "b".repeat(40) : sha;
  assert.match(run([version, otherSha]).stderr, /returned a different Maven preflight source/u);
  assert.equal(git(caller, "status", "--porcelain"), dirty);
});
