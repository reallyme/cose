// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { test } from "node:test";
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
