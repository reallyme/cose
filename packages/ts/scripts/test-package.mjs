// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import { execFileSync } from "node:child_process";
import { copyFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const [, , artifact] = process.argv;
if (artifact === undefined || !isAbsolute(artifact)) {
  process.stderr.write("Provide the absolute path of the reviewed npm tarball.\n");
  process.exit(2);
}
const packageRoot = fileURLToPath(new URL("../", import.meta.url));
const consumer = mkdtempSync(join(tmpdir(), "cose-npm-consumer-"));
try {
  writeFileSync(join(consumer, "package.json"), '{"private":true,"type":"module"}\n');
  copyFileSync(join(packageRoot, "test/operations.test.mjs"), join(consumer, "operations.test.mjs"));
  execFileSync("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", artifact],
    { cwd: consumer, stdio: "inherit" });
  execFileSync(process.execPath, ["--test", "operations.test.mjs"], {
    cwd: consumer,
    env: { ...process.env, COSE_VECTOR_DIRECTORY: resolve(packageRoot, "../../vectors") },
    stdio: "inherit",
  });
} finally {
  rmSync(consumer, { recursive: true, force: true });
}
