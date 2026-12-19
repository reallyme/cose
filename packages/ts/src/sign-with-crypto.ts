// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import { create, isMessage } from "@bufbuild/protobuf";
import { ReallyMeCryptoError, ReallyMeMlDsa, ReallyMeP256Ecdsa } from "@reallyme/crypto";
import { CoseBoundaryError, type Cose, type Sign1WithCrypto } from "./wasm-contract.js";
import {
  CoseAlgorithmIdentifierSchema,
  CoseErrorReason,
  CoseKeyFromPublicBytesRequestSchema,
  type CoseOperationRequest,
  CoseOperationRequestSchema,
  type CoseOperationResult,
  CoseSign1FinishExternalRequestSchema,
  CoseSign1PrepareExternalRequestSchema,
  CoseSignatureAlgorithm,
} from "./generated/reallyme/cose/v1/cose_pb.js";

const signingSecretBytes = 32;
const es256CompressedPublicKeyBytes = 33;
const es256RawPublicKeyBytes = 64;
const es256UncompressedPublicKeyBytes = 65;
const mlDsa44PublicKeyBytes = 1312;
const mlDsa65PublicKeyBytes = 1952;
const mlDsa87PublicKeyBytes = 2592;

function isValidPublicKeyLength(algorithm: CoseSignatureAlgorithm, length: number): boolean {
  switch (algorithm) {
    case CoseSignatureAlgorithm.ES256:
      return length === es256CompressedPublicKeyBytes ||
        length === es256RawPublicKeyBytes ||
        length === es256UncompressedPublicKeyBytes;
    case CoseSignatureAlgorithm.ML_DSA_44:
      return length === mlDsa44PublicKeyBytes;
    case CoseSignatureAlgorithm.ML_DSA_65:
      return length === mlDsa65PublicKeyBytes;
    case CoseSignatureAlgorithm.ML_DSA_87:
      return length === mlDsa87PublicKeyBytes;
    default:
      return false;
  }
}

function isFixedBytes(value: unknown): value is Uint8Array {
  return ArrayBuffer.isView(value) && value instanceof Uint8Array &&
    value.buffer instanceof ArrayBuffer &&
    Reflect.get(value.buffer, "resizable") !== true &&
    Reflect.get(value.buffer, "detached") !== true;
}

function isCose(value: unknown): value is Cose {
  return typeof value === "object" && value !== null &&
    typeof Reflect.get(value, "executeOperation") === "function";
}

function operationResult(cose: Cose, operation: CoseOperationRequest["operation"]): CoseOperationResult["result"] {
  const { outcome } = cose.executeOperation(create(CoseOperationRequestSchema, { operation }));
  if (outcome.case === "result") return outcome.value.result;
  const reason = outcome.case === "error" ? outcome.value.error.value?.reason : undefined;
  throw new CoseBoundaryError(reason ?? CoseErrorReason.BACKEND_INTERNAL);
}

type Sign = (message: Uint8Array, secretKey: Uint8Array) => Uint8Array;

function cryptoSigner(algorithm: CoseSignatureAlgorithm): Sign {
  switch (algorithm) {
    case CoseSignatureAlgorithm.ES256:
      return (message, key) => ReallyMeP256Ecdsa.sign(message, key);
    case CoseSignatureAlgorithm.ML_DSA_44:
      return (message, key) => ReallyMeMlDsa.sign("ML-DSA-44", message, key);
    case CoseSignatureAlgorithm.ML_DSA_65:
      return (message, key) => ReallyMeMlDsa.sign("ML-DSA-65", message, key);
    case CoseSignatureAlgorithm.ML_DSA_87:
      return (message, key) => ReallyMeMlDsa.sign("ML-DSA-87", message, key);
    default:
      throw new CoseBoundaryError(CoseErrorReason.COMMON_UNSUPPORTED_ALGORITHM);
  }
}

/**
 * Signs a COSE Sig_structure through the Crypto SDK using an ES256 private
 * scalar or a pure ML-DSA seed. Install Crypto's WASM provider before using
 * ML-DSA. COSE authenticates the signature against the enrolled public key
 * during assembly, including when the payload is detached.
 */
export const sign1WithCrypto: Sign1WithCrypto = (cose, request, publicKey, secretKey) => {
  if (!isCose(cose) || !isMessage(request, CoseSign1PrepareExternalRequestSchema) ||
      !isFixedBytes(publicKey) || !isFixedBytes(secretKey) ||
      secretKey.byteLength !== signingSecretBytes) {
    throw new CoseBoundaryError(CoseErrorReason.COMMON_INVALID_PARAMETER);
  }
  const sign = cryptoSigner(request.algorithm);
  if (!isValidPublicKeyLength(request.algorithm, publicKey.byteLength)) {
    throw new CoseBoundaryError(CoseErrorReason.KEY_INVALID_KEY_MATERIAL);
  }
  const enrolledPublicKey = new Uint8Array(publicKey);
  try {
    // Validate the enrolled public key before copying or using secretKey.
    const checkedKey = operationResult(cose, {
      case: "keyFromPublicBytes",
      value: create(CoseKeyFromPublicBytesRequestSchema, {
        algorithm: create(CoseAlgorithmIdentifierSchema, {
          algorithm: { case: "signature", value: request.algorithm },
        }),
        publicKey: enrolledPublicKey,
      }),
    });
    if (checkedKey.case !== "keyFromPublicBytes") {
      throw new CoseBoundaryError(CoseErrorReason.BACKEND_INTERNAL);
    }
    checkedKey.value.keyBytes.fill(0);

    const prepared = operationResult(cose, { case: "sign1PrepareExternal", value: request });
    if (prepared.case !== "sign1PrepareExternal") {
      throw new CoseBoundaryError(CoseErrorReason.BACKEND_INTERNAL);
    }
    const message = prepared.value.signatureStructure;
    let key: Uint8Array | undefined;
    let signature: Uint8Array;
    try {
      key = new Uint8Array(secretKey);
      signature = sign(message, key);
    } catch (error: unknown) {
      const reason = error instanceof ReallyMeCryptoError && error.code === "invalid-input"
        ? CoseErrorReason.COMMON_INVALID_PARAMETER
        : CoseErrorReason.PROVIDER_UNAVAILABLE;
      throw new CoseBoundaryError(reason);
    } finally {
      key?.fill(0);
      message.fill(0);
    }
    try {
      const result = operationResult(cose, {
        case: "sign1FinishExternal",
        value: create(CoseSign1FinishExternalRequestSchema, {
          prepared: request,
          publicKey: enrolledPublicKey,
          signature,
        }),
      });
      if (result.case !== "sign1FinishExternal") {
        throw new CoseBoundaryError(CoseErrorReason.BACKEND_INTERNAL);
      }
      return result.value.coseSign1;
    } finally {
      signature.fill(0);
    }
  } finally {
    enrolledPublicKey.fill(0);
  }
};
