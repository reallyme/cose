// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import { assertCompleteOperationContract } from "./check_operation_contract.mjs";
import { callbackChecks, sign1CreateAdapters, sign1VerifyAdapters, signatureChecks } from "./generate_native_records.mjs";
import { schemaScalarClassifications } from "./schema_contract.mjs";
import { rustFunctionBody } from "./release-readiness/operation-contract-routing.mjs";

const files = execFileSync("git", ["ls-files", "-z"], { encoding: "utf8" }).split("\0").filter(Boolean);
const source = new Map(files.filter((path) => /\.(?:rs|proto)$/u.test(path)).map((path) => [path, readFileSync(path, "utf8")]));
function check(changes = new Map()) {
  assertCompleteOperationContract({
    readText: (path) => changes.get(path) ?? source.get(path) ?? readFileSync(path, "utf8"),
    loadTrackedFiles: () => [...new Set([...files, ...changes.keys()])],
    fail: (message) => assert.fail(message),
  });
}

test("the complete schema represents the retained public operation adapters", () => check());
test("a new public operation cannot bypass protobuf", () => {
  assert.throws(() => check(new Map([["crates/cose/src/new_operation.rs", "pub fn new_operation() {}\n"]])), /needs a protobuf contract/u);
});
test("nested and qualified public functions cannot bypass the operation inventory",()=>{
  for(const code of ["pub mod nested { pub fn another_operation() {} }", "pub const fn another_operation() {}", "pub async fn another_operation() {}", "// pub fn documented_only() {}\npub fn another_operation() {}"]){
    assert.throws(()=>check(new Map([["crates/cose/src/new_operation.rs",code]])),/needs a protobuf contract/u);
  }
  for(const path of ["crates/cose/src/api.rs","crates/cose/src/wire.rs","crates/cose/src/operation_contract/providers.rs"]){
    assert.throws(()=>check(new Map([[path,source.get(path)+"\npub fn another_operation() {}\n"]])),/needs a protobuf contract/u);
  }
});
test("a new result cannot silently reuse a different request identifier", () => {
  const path = "crates/proto/proto/reallyme/cose/v1/cose.proto";
  const original = source.get(path);
  assert.equal(typeof original, "string");
  assert.throws(() => check(new Map([[path, original.replace("CoseMac0VerifyResult mac0_verify_detached = 4000;", "CoseMac0VerifyResult mac0_verify_detached = 4001;")]])), /identity differs/u);
});
test("dispatch names in comments do not satisfy an executable route", () => {
  const path = "crates/cose/src/operation_contract/execute.rs";
  const original = source.get(path);
  assert.equal(typeof original, "string");
  assert.throws(() => check(new Map([[path, original.replace("Operation::Mac0VerifyDetached(request)", "Operation::Missing(request) /* Operation::Mac0VerifyDetached(request) */")]])), /exactly one dispatch arm/u);
});
test("fixed-size arrays are accepted without accepting bodyless declarations", () => {
  assert.equal(rustFunctionBody("pub fn key(context: [u8; 32]) -> [u8; 32] { context }", "key"), " context ");
  assert.equal(rustFunctionBody("fn key(context: [u8; 32]); fn other() {}", "key"), null);
});
test("new identifying scalar fields require a schema ownership classification", () => {
  assert.throws(() => schemaScalarClassifications("message Key {\n bytes key = 1;\n}\n"), /ownership classification missing/u);
  assert.deepEqual(schemaScalarClassifications("message Key {\n // SENSITIVE: protected material.\n bytes key = 1;\n}\n"), [{ message: "Key", field: "key", kind: "bytes", sensitivity: "sensitive" }]);
});

test("generated transports must use the declared provider and response pairing", () => {
  const path = "crates/cose/src/generated_contract/wire_transport.rs";
  const original = readFileSync(path, "utf8");
  for (const value of [original.replace("&crate::api::BuiltinProviders", "&other"),
    original.replace("decode_for_request(request, bytes)", "decode(bytes)")]) {
    assert.throws(() => check(new Map([[path, value]])), /invalid generated transport/u);
  }
});

test("Sign1 generation rejects mode drift, lost presence, wrong result and extra adapters", () => {
  const schema = source.get("crates/proto/proto/reallyme/cose/v1/cose.proto");
  const output = sign1CreateAdapters(schema);
  assert.equal([...output.matchAll(/pub fn /gu)].length, 14);
  for (const [from, to] of [
    ["sign1_create.rs#cose_sign1_detached\n", "sign1_create.rs#cose_sign1\n"],
    ["CoseSign1CreateResult sign1_create_profile = 1014;", "CoseSign1VerifyResult sign1_create_profile = 1014;"],
    ["sign1_create.rs#cose_sign1_tagged", "sign1_create.rs#cose_sign1_other"],
    ["optional bytes kid = 4;", "bytes kid = 4;"],
  ]) {
    assert.throws(() => sign1CreateAdapters(schema.replaceAll(from, to)), /Sign1 creation/u);
  }
});

test("Rust signatures require a declared method or operation and a unique destination", () => {
  const schema = source.get("crates/proto/proto/reallyme/cose/v1/cose.proto");
  const proof = signatureChecks(schema).get("check_algorithm_signature.rs");
  assert.match(proof, /const _: fn\(CoseSignatureAlgorithm\) -> bool = CoseSignatureAlgorithm::is_iso;/u);
  for (const replacement of ["Other::is_iso(self) -> bool", "CoseSignatureAlgorithm::undeclared(self) -> bool",
    "CoseSignatureAlgorithm::is_iso(self) -> bool; pub fn extra() {}", "CoseSignatureAlgorithm::is_iso(self) -> bool\n//   CoseSignatureAlgorithm::is_iso(self) -> bool"]) {
    assert.throws(() => signatureChecks(schema.replace("CoseSignatureAlgorithm::is_iso(self) -> bool", replacement)), TypeError);
  }
});

test("every provider port has one compiler check per schema callback", () => {
  const schema = source.get("crates/proto/proto/reallyme/cose/v1/cose.proto");
  const checks = callbackChecks(schema);
  assert.equal(checks.size, 10);
  assert.match(checks.get("callback_certificate_validator.rs"), /CertificateSelection<'a>/u);
  assert.match(checks.get("callback_verification_key.rs"), /&'a \[u8; 32\]/u);
  for (const changed of [schema.replace("//   context_id() -> &[u8; 32]\n", ""),
    schema.replace("//   mac_key(", "//   unexpected("),
    schema.replace("// Rust callbacks: mac0/key.rs#", "// Rust callbacks: mac0/other.rs#")]) {
    assert.throws(() => callbackChecks(changed), TypeError);
  }
});

test("Sign1 verification requires distinct resolver and certificate results", () => {
  const schema = source.get("crates/proto/proto/reallyme/cose/v1/cose.proto");
  assert.equal([...sign1VerifyAdapters(schema).matchAll(/pub fn /gu)].length, 12);
  for (const changed of [
    schema.replace("CoseSign1X5ChainResult sign1_verify_x5chain = 1017;", "CoseSign1VerifyResult sign1_verify_x5chain = 1017;"),
    schema.replace("sign1_verify.rs#cose_verify1_detached_with_exact_algorithm", "sign1_verify.rs#cose_verify1_with_exact_algorithm"),
  ]) assert.throws(() => sign1VerifyAdapters(changed), /Sign1 verification/u);
});

test("response_v2 validation and pairing must both handle every operation branch", () => {
  const path = "crates/cose/src/operation_contract/response_v2.rs";
  const original = source.get(path);
  assert.equal(typeof original, "string");
  for (const [from, to] of [
    [
      "Some(CoseOperationResultBranch::Mac0VerifyDetached(value)) => {",
      "Some(CoseOperationResultBranch::MissingVariant(value)) => {",
    ],
    [
      "Some(CoseOperationResultBranch::Mac0VerifyDetached(_))",
      "Some(CoseOperationResultBranch::MissingVariant(_))",
    ],
  ]) {
    const mutated = original.replace(from, to);
    assert.notEqual(mutated, original);
    assert.throws(() => check(new Map([[path, mutated]])), /lacks response validation\/pairing/u);
  }
});
