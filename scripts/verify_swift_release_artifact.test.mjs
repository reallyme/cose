// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const prepare = fileURLToPath(new URL("./prepare_swift_binary_manifest.mjs", import.meta.url));
const verify = fileURLToPath(new URL("./verify_swift_release_artifact.mjs", import.meta.url));
const source = readFileSync(new URL("../Package.swift", import.meta.url), "utf8");

test("verify the binary target SwiftPM resolves for a release", (context) => {
  const directory = mkdtempSync(join(tmpdir(), "cose-swift-verification-"));
  context.after(() => rmSync(directory, { recursive: true, force: true }));
  mkdirSync(join(directory, "scripts"));
  const localPrepare = join(directory, "scripts", "prepare_swift_binary_manifest.mjs");
  copyFileSync(prepare, localPrepare);
  const manifest = join(directory, "Package.swift");
  const archive = join(directory, "ReallyMeCoseFFI.xcframework.zip");
  const sidecar = join(directory, "ReallyMeCoseFFI.xcframework.checksum");
  const version = "1.2.3";
  const bytes = Buffer.from("bounded Swift checksum test fixture\n");
  const digest = createHash("sha256").update(bytes).digest("hex");
  writeFileSync(archive, bytes);
  writeFileSync(sidecar, `${digest}\n`);
  writeFileSync(manifest, source);
  execFileSync(process.execPath, [localPrepare, version, digest]);
  const bound = readFileSync(manifest, "utf8");

  const run = (expectedVersion = version) => spawnSync(process.execPath,
    [verify, archive, sidecar, manifest, expectedVersion], { encoding: "utf8" });
  const expectFailure = (pattern, expectedVersion) => {
    const outcome = run(expectedVersion);
    assert.equal(outcome.status, 1, outcome.stderr);
    assert.match(outcome.stderr, pattern);
  };

  const valid = run();
  assert.equal(valid.status, 0, valid.stderr);

  const alternateTarget = bound.replace("if localArtifactPath.isEmpty {", "if false {")
    .replace("path: localArtifactPath", 'path: "build/Alternate.xcframework"');
  writeFileSync(manifest, alternateTarget);
  expectFailure(/resolved Swift binary target/);

  const missingBinaryDependency = bound.replace(/^[ \t]*"ReallyMeCoseFFI",[ \t]*\r?\n/mu, "");
  assert.notEqual(missingBinaryDependency, bound, "remove the facade's native dependency from the fixture");
  writeFileSync(manifest, missingBinaryDependency);
  expectFailure(/does not link the verified Swift binary/);

  writeFileSync(manifest, bound);
  expectFailure(/resolved Swift binary target/, "1.2.4");

  writeFileSync(archive, "different archive bytes\n");
  expectFailure(/does not match its checksum sidecar/);
});
