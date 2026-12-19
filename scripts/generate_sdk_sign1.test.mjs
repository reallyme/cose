// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import { nativeAbi } from "./generate_native_abi.mjs";
import { mobileErrors } from "./generate_mobile_errors.mjs";
import { sign1Models } from "./generate_sdk_sign1.mjs";

const cwd = new URL("../", import.meta.url);
const schema = readFileSync(new URL("crates/proto/proto/reallyme/cose/v1/cose.proto", cwd), "utf8");
const {version} = nativeAbi(schema);
const descriptor = JSON.parse(execFileSync("buf", [
  "build", "--as-file-descriptor-set", "--exclude-source-info", "--exclude-imports", "-o", "-#format=json",
], { cwd, maxBuffer: 4_194_304 }));

test("both SDKs preserve absent detached payloads and binary certificate chains", () => {
  const models = sign1Models(descriptor, version, schema);
  assert.equal(models.size, 3);
  for (const [path, source] of models) {
    assert.equal(readFileSync(new URL(path, cwd), "utf8"), source);
    if (path.endsWith(".ts")) continue;
    assert.match(source, /payload: (?:Data|ByteArray)\?/u);
    assert.match(source, /x5chain: (?:\[Data\]|List<ByteArray>)/u);
  }
});

test("signer encodings, registrations and WASM operation routes are closed", () => {
  for (const [from, to] of [
    ['fn rm_cose_derive_kid(', 'fn rm_cose_other('],
    ["ES256 MESSAGE ECDSA_DER", "ES256 MESSAGE COSE_NATIVE"],
    ["ML_DSA_87 MESSAGE", "ES256 MESSAGE"],
    ["executeProtoJson => executeOperationJson", "executeProtoJson => executeOperation"],
    ["createCose => CoseOperationRequest", "createCose => CoseOperationResult"],
    ["sign1WithCrypto => sign1_prepare_external", "sign1WithCrypto => sign1_finish_external"],
  ]) {
    assert.throws(() => sign1Models(descriptor, version, schema.replace(from, to)), TypeError);
  }
});

test("unexpected callback, certificate, content and type layouts fail generation", () => {
  for (const [record, key, patch] of [
    ["CoseSign1VerifyRequest", "expected_kid", {type: "TYPE_STRING"}],
    ["CoseSign1VerifyProfileRequest", "detached_payload", {label: "LABEL_REPEATED"}],
    ["CoseOperationRequest", "sign1_verify_external", {number: 999}],
    ["CoseProviderCallRequest", "sign", {number: 999}],
    ["CoseSigningInput", "message", {oneofIndex: undefined}],
    ["CoseOperationResponseV2", "error", {oneofIndex: 99}],
    ["CoseOperationResult", "sign1_finish_external", {number: 999}],
    ["CoseSign1FinishExternalRequest", "prepared", {typeName: ".reallyme.cose.v1.CoseOpaqueBytes"}],
    ["CoseSign1SignatureStructureResult", "signature_structure", {type: "TYPE_STRING"}],
    ["CoseX5Chain", "certificates_der", {label: "LABEL_OPTIONAL"}],
    ["CoseSign1VerifyResult", "payload", {type: "TYPE_STRING"}],
    ["CoseSign1Options", "tag", {proto3Optional: true}],
    ["CoseType", "content_format", {type: "TYPE_UINT32"}],
  ]) {
    const changed = structuredClone(descriptor);
    const message = changed.file.flatMap(file => file.messageType ?? []).find(value => value.name === record);
    Object.assign(message.field.find(value => value.name === key), patch);
    assert.throws(() => sign1Models(changed, version, schema), TypeError);
  }
});

test("mobile registrations retain exact reason and algorithm identities", () => {
  for (const [path, source] of mobileErrors(descriptor)) {
    assert.equal(readFileSync(new URL(path, cwd), "utf8"), source);
  }
  for (const patch of [
    {number: 0}, {number: -1}, {number: 2 ** 31}, {number: "201"},
    {name: "COSE_SIGNATURE_ALGORITHM_UNSPECIFIED"}, {name: "OTHER_ES256"},
    {name: "COSE_SIGNATURE_ALGORITHM_REPLACEMENT"}, {options: {deprecated: true}},
  ]) {
    const changed = structuredClone(descriptor);
    const algorithms = changed.file.flatMap(file => file.enumType ?? []).find(item => item.name === "CoseSignatureAlgorithm");
    Object.assign(algorithms.value.find(value => value.name === "COSE_SIGNATURE_ALGORITHM_ES256"), patch);
    assert.throws(() => mobileErrors(changed), TypeError);
  }
  const changed = structuredClone(descriptor);
  const reasons = changed.file.flatMap(file => file.enumType ?? []).find(item => item.name === "CoseErrorReason");
  reasons.value.push({name: "COSE_ERROR_REASON_EXTRA", number: reasons.value[1].number});
  assert.throws(() => mobileErrors(changed), TypeError);
});

test("native declarations reject missing lanes, ambiguous exports and invalid versions", () => {
  for (const changed of [
    schema.replace(/^\/\/ ABI jni: .*$/gmu, ""),
    schema.replace("js_name = executeOperationJson", "js_name = executeOperation"),
    schema.replace("rm_cose_sign1_max_aad()", "rm_cose_sign1_max_envelope()"),
    schema.replace('jni: pub extern "system"', 'jni: pub extern "C"'),
    schema.replace("Mobile ABI version: " + version, "Mobile ABI version: 2147483648"),
  ]) {
    assert.notEqual(changed, schema);
    assert.throws(() => nativeAbi(changed), TypeError);
  }
});

test("the C header preserves every declared ABI parameter and its position", () => {
  const header = readFileSync(new URL("crates/ffi/include/ReallyMeCoseFFI.h", cwd), "utf8");
  const types = new Map([["i32", "int32_t"], ["usize", "size_t"], ["bool", "bool"], ["Input", "rm_cose_input"],
    ["Output", "rm_cose_output"], ["Receipt", "rm_cose_receipt"], ["Option<Callback>", "rm_cose_signer"],
    ["*mut c_void", "void *"]]);
  const prototypes = new Map();
  for (const [, name, args, result] of schema.matchAll(/^\/\/ ABI c_abi: pub (?:unsafe )?extern "C" fn (\w+)\((.*)\) -> (\w+)$/gmu)) {
    const parameters = args ? args.split(", ").map(parameter => {
      const [key, type] = parameter.split(": ");
      assert.ok(types.has(type));
      return types.get(type) + " " + key;
    }).join(", ") : "void";
    prototypes.set(name, types.get(result) + " " + name + "(" + parameters + ");");
  }
  const actual = header.replace(/\/\*[\s\S]*?\*\//gu, "").replace(/\s+/gu, " ").replace(/\*(\w)/gu, "* $1");
  const declarations = [...actual.matchAll(/(\w+) (rm_cose_\w+)\([^;]*?\);/gu)];
  assert.ok(prototypes.size > 0);
  for (const [declaration, , name] of declarations) {
    assert.equal(declaration, prototypes.get(name));
    prototypes.delete(name);
  }
  assert.equal(prototypes.size, 0);
});

test("inspected keys expose only the canonical registrations emitted by Rust", () => {
  for (const source of ["COSE_SIGNATURE_ALGORITHM_UNSPECIFIED", "COSE_SIGNATURE_ALGORITHM_ECDSA_P256_SHA256",
    "COSE_SIGNATURE_ALGORITHM_ES256", "COSE_SIGNATURE_ALGORITHM_UNKNOWN"]) {
    const changed = structuredClone(descriptor);
    const file = changed.file.find(item => item.name === "reallyme/cose/v1/cose.proto");
    const selector = file.options["[buffa.ext.file]"].adapters.selectors.find(item => item.name === "CoseSignatureAlgorithm");
    selector.variants.find(item => item.name === "Ed25519").source = source;
    assert.throws(() => sign1Models(changed, version, schema), /canonical key registration/u);
  }
});
