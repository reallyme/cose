// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import { sign1Models } from "./generate_sdk_sign1.mjs";

const cwd = new URL("../", import.meta.url);
const descriptor = JSON.parse(execFileSync("buf", [
  "build", "--as-file-descriptor-set", "--exclude-source-info", "--exclude-imports", "-o", "-#format=json",
], { cwd, maxBuffer: 4_194_304 }));

test("both SDKs preserve absent detached payloads and binary certificate chains", () => {
  const models = sign1Models(descriptor);
  assert.equal(models.size, 2);
  for (const [path, source] of models) {
    assert.equal(readFileSync(new URL(path, cwd), "utf8"), source);
    assert.match(source, /payload: (?:Data|ByteArray)\?/u);
    assert.match(source, /x5chain: (?:\[Data\]|List<ByteArray>)/u);
  }
});

test("unexpected certificate, content and type layouts fail generation", () => {
  for (const [record, key, patch] of [
    ["CoseX5Chain", "certificates_der", {label: "LABEL_OPTIONAL"}],
    ["CoseSign1VerifyResult", "payload", {type: "TYPE_STRING"}],
    ["CoseSign1Options", "tag", {proto3Optional: true}],
    ["CoseType", "content_format", {type: "TYPE_UINT32"}],
  ]) {
    const changed = structuredClone(descriptor);
    const message = changed.file.flatMap(file => file.messageType ?? []).find(value => value.name === record);
    Object.assign(message.field.find(value => value.name === key), patch);
    assert.throws(() => sign1Models(changed), TypeError);
  }
});
