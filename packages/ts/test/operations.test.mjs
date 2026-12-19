// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { ECDH } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  CoseBoundaryError, CoseErrorReason, create, createCose, fromBinary, sign1WithCrypto, toBinary,
} from "@reallyme/cose";
import {
  CoseContentMode,
  CoseOperationRequestSchema,
  CoseOperationResponseV2Schema,
  CoseSign1PrepareExternalRequestSchema,
  CoseSignatureAlgorithm,
} from "@reallyme/cose/proto";
import { maxMessageBytes } from "@reallyme/cose/wasm/reallyme_cose_wasm.js";
import { installReallyMeWasmProvider, ReallyMeMlDsa, ReallyMeP256Ecdsa } from "@reallyme/crypto";
import * as cryptoWasm from "@reallyme/crypto/wasm/reallyme_crypto_wasm.js";

const vectors = process.env.COSE_VECTOR_DIRECTORY ??
  fileURLToPath(new URL("../../../vectors/", import.meta.url));
const asset = import.meta.resolve("@reallyme/cose/wasm/reallyme_cose_wasm_bg.wasm");
const cose = await createCose(await readFile(new URL(asset)));
const request = (operation) => create(CoseOperationRequestSchema, { operation });
const decode = (response) => fromBinary(CoseOperationResponseV2Schema, response);
const hex = (text) => Uint8Array.from(Buffer.from(text, "hex"));

function result(response, operation) {
  assert.equal(response.outcome.case, "result");
  assert.equal(response.outcome.value.result.case, operation);
  return response.outcome.value.result.value;
}

function failure(response, reason) {
  assert.equal(response.outcome.case, "error");
  assert.equal(response.outcome.value.error.case, "primitive");
  assert.equal(response.outcome.value.error.value.reason, reason);
}

test("ES256 two-step signing is byte-identical to the shared mobile fixture", async () => {
  const source = await readFile(`${vectors}/mobile-es256.txt`, "utf8");
  const fixture = new Map(source.split(/\r?\n/u).filter((line) => line && !line.startsWith("#"))
    .map((line) => line.split("=")));
  const prepare = {
    algorithm: CoseSignatureAlgorithm.ES256,
    mode: CoseContentMode.ATTACHED,
    payload: hex(fixture.get("payload")),
    kid: hex(fixture.get("kid")),
  };
  const prepareRequest = request({ case: "sign1PrepareExternal", value: prepare });
  const preparation = result(cose.executeOperation(prepareRequest), "sign1PrepareExternal");
  assert.deepEqual(preparation.signatureStructure, hex(fixture.get("sig_structure")));
  const finishRequest = request({ case: "sign1FinishExternal", value: {
    prepared: prepare,
    publicKey: hex(fixture.get("public_key")),
    signature: hex(fixture.get("signature_der")),
  } });
  const response = result(cose.executeOperation(finishRequest), "sign1FinishExternal");
  assert.deepEqual(response.coseSign1, hex(fixture.get("envelope")));
});

test("the packaged WASM verifies all three ML-DSA suites and rejects bad signatures", async () => {
  const fixture = JSON.parse(await readFile(`${vectors}/cose-sign1-pq.json`, "utf8"));
  const algorithms = new Map([
    ["ML-DSA-44", CoseSignatureAlgorithm.ML_DSA_44],
    ["ML-DSA-65", CoseSignatureAlgorithm.ML_DSA_65],
    ["ML-DSA-87", CoseSignatureAlgorithm.ML_DSA_87],
  ]);
  const reasons = new Map([
    ["InvalidSignature", CoseErrorReason.SIGN1_INVALID_SIGNATURE],
    ["InvalidSignatureEncoding", CoseErrorReason.SIGN1_INVALID_SIGNATURE_ENCODING],
  ]);
  const signatureSizes = new Map([
    [CoseSignatureAlgorithm.ML_DSA_44, 2420],
    [CoseSignatureAlgorithm.ML_DSA_65, 3309],
    [CoseSignatureAlgorithm.ML_DSA_87, 4627],
  ]);
  const tested = new Set();
  for (const vector of fixture.cases) {
    const algorithm = algorithms.get(vector.algorithm);
    assert.notEqual(algorithm, undefined, vector.id);
    const verification = request({ case: "sign1VerifyExternal", value: { request: {
      coseSign1: hex(vector.cose_sign1_hex),
      publicKey: hex(vector.public_key_hex),
      expectedKid: hex(vector.kid_hex),
      requireKid: true,
      allowedAlgorithms: [algorithm],
      publicKeyAlgorithm: algorithm,
    } } });
    const response = cose.executeOperation(verification);
    if (vector.expected_error === null) {
      tested.add(algorithm);
      const verified = result(response, "sign1VerifyExternal").verified;
      const finish = request({ case: "sign1FinishExternal", value: {
        prepared: {
          algorithm,
          mode: CoseContentMode.ATTACHED,
          payload: hex(vector.payload_hex),
          kid: hex(vector.kid_hex),
        },
        publicKey: hex(vector.public_key_hex),
        signature: hex(vector.cose_sign1_hex).slice(-signatureSizes.get(algorithm)),
      } });
      assert.deepEqual(result(cose.executeOperation(finish), "sign1FinishExternal").coseSign1,
        hex(vector.cose_sign1_hex), vector.id);
      assert.deepEqual(verified.payload, hex(vector.payload_hex), vector.id);
      assert.deepEqual(verified.kid, hex(vector.kid_hex), vector.id);
    } else {
      assert.ok(reasons.has(vector.expected_error), vector.id);
      failure(response, reasons.get(vector.expected_error));
    }
  }
  assert.deepEqual(tested, new Set(algorithms.values()));
  assert.equal(fixture.cases.length, 15);
});

test("the JavaScript Crypto SDK signs ES256 and all three ML-DSA suites for the COSE core", async () => {
  const seed = new Uint8Array(32).fill(1);
  const payload = new TextEncoder().encode("published Crypto SDK");
  const kid = Uint8Array.of(1, 2, 3);
  const prepare = (algorithm) => create(CoseSign1PrepareExternalRequestSchema, {
    algorithm, mode: CoseContentMode.ATTACHED, payload, kid,
  });
  const checkSigned = (algorithm, publicKey) => {
    const encoded = sign1WithCrypto(cose, prepare(algorithm), publicKey, seed);
    const verified = result(cose.executeOperation(request({ case: "sign1VerifyExternal", value: { request: {
      coseSign1: encoded, publicKey, expectedKid: kid, requireKid: true,
      allowedAlgorithms: [algorithm], publicKeyAlgorithm: algorithm,
    } } })), "sign1VerifyExternal");
    assert.deepEqual(verified.verified.payload, payload);
  };
  try {
    const compressed = ReallyMeP256Ecdsa.derivePublicKey(seed);
    const publicKey = new Uint8Array(ECDH.convertKey(compressed, "prime256v1", undefined, undefined, "uncompressed"));
    checkSigned(CoseSignatureAlgorithm.ES256, publicKey);
    const es256 = prepare(CoseSignatureAlgorithm.ES256);
    assert.throws(() => sign1WithCrypto(null, es256, publicKey, seed),
      (error) => error instanceof CoseBoundaryError && error.reason === CoseErrorReason.COMMON_INVALID_PARAMETER);
    for (const args of [
      [es256, publicKey, Uint8Array.of(1)],
      [null, publicKey, seed],
      [es256, [], seed],
      [es256, new Uint8Array(new SharedArrayBuffer(65)), seed],
    ]) {
      assert.throws(() => sign1WithCrypto(cose, ...args),
        (error) => error instanceof CoseBoundaryError && error.reason === CoseErrorReason.COMMON_INVALID_PARAMETER);
    }
    assert.throws(() => sign1WithCrypto(cose, es256, new Uint8Array(65), seed),
      (error) => error instanceof CoseBoundaryError && error.reason === CoseErrorReason.KEY_INVALID_KEY_MATERIAL);
    const unreachableCose = {
      executeOperation() { assert.fail("invalid publicKey length must be rejected before copying or invoking WASM"); },
      executeProtobuf() { assert.fail("unexpected executeProtobuf"); },
      executeProtoJson() { assert.fail("unexpected executeProtoJson"); },
    };
    for (const badLength of [0, 32, 66, 1024 * 1024]) {
      assert.throws(() => sign1WithCrypto(unreachableCose, es256, new Uint8Array(badLength), seed),
        (error) => error instanceof CoseBoundaryError && error.reason === CoseErrorReason.KEY_INVALID_KEY_MATERIAL);
    }
    const other = new Uint8Array(32).fill(2);
    try {
      assert.throws(() => sign1WithCrypto(cose, prepare(CoseSignatureAlgorithm.ES256), publicKey, other),
        (error) => error instanceof CoseBoundaryError && error.reason === CoseErrorReason.SIGN1_INVALID_SIGNATURE);
    } finally {
      other.fill(0);
    }
    const wasm = import.meta.resolve("@reallyme/crypto/wasm/reallyme_crypto_wasm_bg.wasm");
    cryptoWasm.initSync({ module: await readFile(new URL(wasm)) });
    installReallyMeWasmProvider(cryptoWasm);
    for (const [algorithm, suite] of [
      [CoseSignatureAlgorithm.ML_DSA_44, "ML-DSA-44"],
      [CoseSignatureAlgorithm.ML_DSA_65, "ML-DSA-65"],
      [CoseSignatureAlgorithm.ML_DSA_87, "ML-DSA-87"],
    ]) {
      const pair = ReallyMeMlDsa.deriveKeyPair(suite, seed);
      try {
        checkSigned(algorithm, pair.publicKey);
      } finally {
        pair.secretKey.fill(0);
      }
    }
  } finally {
    seed.fill(0);
  }
});

test("binary and ProtoJSON share routing and typed limits", () => {
  const binary = toBinary(CoseOperationRequestSchema, request({ case: "contractInfo", value: {} }));
  const json = new TextEncoder().encode('{"contractInfo":{}}');
  const got = cose.executeProtobuf(binary);
  result(decode(got), "contractInfo");
  assert.deepEqual(cose.executeProtoJson(json), got);
  failure(decode(cose.executeProtobuf(Uint8Array.of(255))), CoseErrorReason.COMMON_MALFORMED_PROTOBUF);
  failure(decode(cose.executeProtobuf(Uint8Array.of(8, 1))), CoseErrorReason.COMMON_MALFORMED_PROTOBUF);
  failure(decode(cose.executeProtobuf(new Uint8Array(maxMessageBytes() + 1))), CoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED);
  failure(decode(cose.executeProtoJson(Uint8Array.of(255))), CoseErrorReason.COMMON_MALFORMED_JSON);
  failure(decode(cose.executeProtoJson(new TextEncoder().encode('{"unknown":{}}'))), CoseErrorReason.COMMON_MALFORMED_JSON);
  failure(decode(cose.executeProtoJson(new Uint8Array(4 * 1024 * 1024))), CoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED);
  failure(decode(cose.executeProtobuf(new Uint8Array(new SharedArrayBuffer(32)))), CoseErrorReason.COMMON_INVALID_PARAMETER);
  const transferred = new Uint8Array(32);
  structuredClone(transferred.buffer, { transfer: [transferred.buffer] });
  failure(decode(cose.executeProtobuf(transferred)), CoseErrorReason.COMMON_INVALID_PARAMETER);
  for (const invalid of [null, {}, { operation: {} }, { $typeName: "reallyme.cose.v1.CoseOperationResult" }]) {
    assert.throws(() => cose.executeOperation(invalid),
      { name: CoseBoundaryError.name, reason: CoseErrorReason.COMMON_INVALID_PARAMETER });
  }
  assert.throws(() => cose.executeProtobuf("invalid"), { name: CoseBoundaryError.name, reason: CoseErrorReason.COMMON_INVALID_PARAMETER });
});
