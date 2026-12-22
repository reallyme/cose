// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { descriptorReader, readDescriptor } from "./generate_descriptor_reader.mjs";

test("the descriptor reader is reproducible and runs in an npm-free checkout", t => {
  const file = new URL("./gen/file_descriptor_set.mjs", import.meta.url);
  assert.equal(readFileSync(file, "utf8"), descriptorReader());
  const root = mkdtempSync(join(tmpdir(), "descriptor-reader-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, "scripts/gen"), { recursive: true });
  copyFileSync(file, join(root, "scripts/gen/file_descriptor_set.mjs"));
  copyFileSync(new URL("./generate_descriptor_reader.mjs", import.meta.url),
    join(root, "scripts/generate_descriptor_reader.mjs"));
  const program = `
    import { readDescriptor } from "./scripts/generate_descriptor_reader.mjs";
    const data = readDescriptor(process.argv[1]);
    if (data.file[0].name !== "fixture.proto") process.exitCode = 1;
  `;
  const input = JSON.stringify({ file: [{ name: "fixture.proto" }] });
  execFileSync(process.execPath, ["--no-global-search-paths", "--input-type=module", "-e", program, input],
    { cwd: root, env: {} });
});

test("the descriptor boundary checks nested shapes and preserves Buf extension options", () => {
  const option = { "[example.v1.option]": { name: "kept" } };
  const data = { file: [{ name: "fixture.proto", options: option }] };
  assert.deepEqual(readDescriptor(Buffer.from(JSON.stringify(data))), data);
  for (const item of [
    null, [], { name: 1 }, { options: [] }, { options: { unknown: true } },
    { messageType: [{ field: [{ number: "1" }] }] },
    { messageType: [{ field: [{ number: 2147483648 }] }] },
    { messageType: [{ field: [{ proto3Optional: 1 }] }] },
    { dependency: "missing-list" }, { "[example.v1.option]": {} },
  ]) assert.throws(() => readDescriptor(JSON.stringify({ file: [item] })), TypeError);
  let nested = {};
  for (let depth = 0; depth < 150; depth += 1) nested = { nestedType: [nested] };
  assert.throws(() => readDescriptor(JSON.stringify({ file: [{ messageType: [nested] }] })), TypeError);
  assert.throws(() => readDescriptor(Buffer.from([0xff])), TypeError);
});
