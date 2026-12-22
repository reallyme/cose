#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { decodeSwiftPackage } from "./gen/publication.mjs";
import { execFileSync } from "node:child_process";
import { lstatSync, readFileSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";

const CHECKSUM_PATTERN = /^[0-9a-f]{64}$/u;
const VERSION_PATTERN = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/u;
const MAX_ARCHIVE_BYTES = 536_870_912;
const MAX_MANIFEST_BYTES = 1_048_576;

const fail = (message) => {
  console.error(`Swift release artifact verification failed: ${message}`);
  process.exit(1);
};

const [, , archivePath, sidecarPath, manifestPath, expectedVersion] = process.argv;
if (
  archivePath === undefined ||
  sidecarPath === undefined ||
  manifestPath === undefined ||
  expectedVersion === undefined ||
  basename(manifestPath) !== "Package.swift" ||
  !VERSION_PATTERN.test(expectedVersion)
) {
  fail("expected an archive, checksum sidecar, Package.swift, and semantic version");
}

const assertRegularFile = (path, maximumBytes, label) => {
  let status;
  try {
    status = lstatSync(path);
  } catch {
    fail(`${label} is inaccessible`);
  }
  if (status.isSymbolicLink() || !status.isFile() || status.size === 0 || status.size > maximumBytes) {
    fail(`${label} is not a bounded regular file`);
  }
};

const readRegularFile = (path, maximumBytes, label) => {
  assertRegularFile(path, maximumBytes, label);
  try {
    return readFileSync(path);
  } catch {
    fail(`${label} could not be read`);
  }
};

assertRegularFile(archivePath, MAX_ARCHIVE_BYTES, "xcframework archive");
const sidecarText = readRegularFile(sidecarPath, 128, "checksum sidecar").toString("utf8");
const sidecar = sidecarText.endsWith("\n") ? sidecarText.slice(0, -1) : "";
assertRegularFile(manifestPath, MAX_MANIFEST_BYTES, "Swift package manifest");
if (!CHECKSUM_PATTERN.test(sidecar) || sidecarText !== `${sidecar}\n`) {
  fail("checksum sidecar is malformed");
}

let computedChecksum;
try {
  computedChecksum = execFileSync("swift", ["package", "compute-checksum", archivePath], {
    encoding: "utf8",
    maxBuffer: 1024,
    stdio: ["ignore", "pipe", "ignore"],
  }).trim();
} catch {
  fail("SwiftPM could not compute the archive checksum");
}
if (!CHECKSUM_PATTERN.test(computedChecksum)) {
  fail("SwiftPM returned a malformed archive checksum");
}
if (computedChecksum !== sidecar) {
  fail("downloaded archive does not match its checksum sidecar");
}

// Let SwiftPM evaluate the manifest's control flow and interpolation. A string
// elsewhere in Package.swift cannot establish which binary consumers resolve.
let metadata;
const releaseEnvironment = { ...process.env };
delete releaseEnvironment.REALLYME_COSE_SWIFTPM_USE_LOCAL;
try {
  metadata = decodeSwiftPackage(execFileSync("swift", ["package", "--package-path", dirname(resolve(manifestPath)), "dump-package"], {
    encoding: "utf8",
    maxBuffer: 1_048_576,
    stdio: ["ignore", "pipe", "ignore"],
    timeout: 60_000,
    env: releaseEnvironment,
  }));
} catch {
  fail("SwiftPM could not evaluate the release manifest");
}
if (!Array.isArray(metadata?.targets) || !Array.isArray(metadata?.products)) {
  fail("SwiftPM returned invalid release metadata");
}
const binaryName = "ReallyMeCoseFFI";
const packageName = "ReallyMeCose";
const binary = metadata.targets.filter((target) => target?.name === binaryName);
const expectedUrl = `https://github.com/reallyme/cose/releases/download/v${expectedVersion}/ReallyMeCoseFFI.xcframework.zip`;
if (binary.length !== 1 || binary[0].type !== "binary" || binary[0].path != null ||
    binary[0].url !== expectedUrl || binary[0].checksum !== computedChecksum) {
  fail("resolved Swift binary target does not match the verified release archive");
}
const facade = metadata.targets.find((target) => target?.name === packageName && target.type === "regular");
const product = metadata.products.find((entry) => entry?.name === packageName);
if (!Array.isArray(facade?.dependencies) || !facade.dependencies.some((entry) =>
  entry?.byName?.[0] === binaryName || entry?.target?.[0] === binaryName) ||
  !Array.isArray(product?.type?.library) || !Array.isArray(product?.targets) || !product.targets.includes(packageName)) {
  fail("resolved ReallyMeCose library product does not link the verified Swift binary");
}

console.log("Swift release archive, sidecar, and Package.swift are byte-bound and consistent");
