// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const packageRoot = resolve(root, "packages/ts");
const output = join(packageRoot, "src/generated");
const plugin = resolve(root, "packages/ts/node_modules/.bin/protoc-gen-es");
const args = process.argv.slice(2);
const checking = args.length === 1 && args[0] === "--check";
if (!checking && args.length !== 0) {
  throw new TypeError("Expected only --check or no arguments");
}
const scratch = mkdtempSync(join(tmpdir(), "cose-typescript-proto-"));
const stage = join(scratch, "src/generated");
const files = (directory) =>
  readdirSync(directory, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => join(entry.parentPath.slice(directory.length), entry.name))
    .sort();

try {
  if (execFileSync("buf", ["--version"], { encoding: "utf8" }).trim() !== "1.76.0" ||
      execFileSync(plugin, ["--version"], { encoding: "utf8" }).trim() !== "protoc-gen-es v2.17.0") {
    process.stderr.write("COSE protobuf generation requires Buf 1.76.0 and protoc-gen-es 2.17.0.\n");
    process.exitCode = 1;
  } else {
    // Resolve the package's Buf template and pinned plugin together. Stage
    // the entire output tree so a freshness check never rewrites sources.
    execFileSync("buf", [
      "generate", "../..", "--path", "../../crates/proto/proto/reallyme", "--output", scratch,
    ], { cwd: packageRoot, stdio: "inherit" });
    const actual = files(stage);
    for (const file of actual) {
      const path = join(stage, file);
      // Preserve generator output with a single terminal newline.
      writeFileSync(path, readFileSync(path, "utf8").trimEnd() + "\n");
    }
    if (checking) {
      if (JSON.stringify(actual) !== JSON.stringify(files(output)) ||
          actual.some((path) => !readFileSync(join(stage, path)).equals(readFileSync(join(output, path))))) {
        process.stderr.write("Regenerate the COSE TypeScript protobuf bindings.\n");
        process.exitCode = 1;
      }
    } else {
      rmSync(output, { recursive: true, force: true });
      cpSync(stage, output, { recursive: true });
    }
  }
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
