// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import { fromBinary, toBinary } from "@bufbuild/protobuf";
import {
  CoseErrorReason,
  type CoseOperationRequest,
  CoseOperationRequestSchema,
  type CoseOperationResponseV2,
  CoseOperationResponseV2Schema,
} from "./generated/reallyme/cose/v1/cose_pb.js";

export { CoseErrorReason };

/** Transport failures use the same stable reason codes as the protobuf contract. */
export class CoseBoundaryError extends Error {
  constructor(public readonly reason: CoseErrorReason) {
    super("COSE WebAssembly request failed");
    this.name = "CoseBoundaryError";
  }
}

export type Cose = Readonly<{
  executeOperation(request: Readonly<CoseOperationRequest>): CoseOperationResponseV2;
  executeProtobuf(request: Uint8Array): Uint8Array;
  executeProtoJson(request: Uint8Array): Uint8Array;
}>;

export type CoseWasmSource = BufferSource | URL | Request | Response | WebAssembly.Module;

function isBytes(value: unknown): value is Uint8Array {
  return ArrayBuffer.isView(value) && value instanceof Uint8Array;
}

function executeBytes(operation: unknown, request: Uint8Array): Uint8Array {
  if (!isBytes(request)) throw new CoseBoundaryError(CoseErrorReason.COMMON_INVALID_PARAMETER);
  try {
    if (typeof operation === "function") {
      const response: unknown = Reflect.apply(operation, undefined, [request]);
      if (isBytes(response)) return response;
    }
  } catch {
    // The loader can throw a host exception or WASM trap. Its text may contain
    // details specific to the runtime and is never part of the public error.
    throw new CoseBoundaryError(CoseErrorReason.BACKEND_INTERNAL);
  }
  throw new CoseBoundaryError(CoseErrorReason.BACKEND_INTERNAL);
}

/** Initialize the bundled WASM, or provide its bytes in runtimes without file-URL fetch. */
export async function createCose(source?: CoseWasmSource): Promise<Cose> {
  let binaryOperation: unknown;
  let jsonOperation: unknown;
  try {
    const loader: unknown = await import("./wasm/reallyme_cose_wasm.js");
    if (typeof loader !== "object" || loader === null) {
      throw new CoseBoundaryError(CoseErrorReason.BACKEND_INTERNAL);
    }
    const init: unknown = Reflect.get(loader, "default");
    binaryOperation = Reflect.get(loader, "executeOperation");
    jsonOperation = Reflect.get(loader, "executeOperationJson");
    if (typeof init !== "function" || typeof binaryOperation !== "function" || typeof jsonOperation !== "function") {
      throw new CoseBoundaryError(CoseErrorReason.BACKEND_INTERNAL);
    }
    await Reflect.apply(init, undefined, source === undefined ? [] : [{ module_or_path: source }]);
  } catch {
    throw new CoseBoundaryError(CoseErrorReason.BACKEND_INTERNAL);
  }

  return Object.freeze({
    executeOperation(request: Readonly<CoseOperationRequest>): CoseOperationResponseV2 {
      let encoded: Uint8Array;
      try {
        encoded = toBinary(CoseOperationRequestSchema, request);
      } catch {
        throw new CoseBoundaryError(CoseErrorReason.COMMON_INVALID_PARAMETER);
      }
      try {
        const response = executeBytes(binaryOperation, encoded);
        try {
          // Decoded byte fields borrow the owned response buffer. The caller
          // owns the returned byte fields and can wipe them after use.
          return fromBinary(CoseOperationResponseV2Schema, response, { readUnknownFields: false });
        } catch {
          response.fill(0);
          throw new CoseBoundaryError(CoseErrorReason.BACKEND_INTERNAL);
        }
      } finally {
        encoded.fill(0);
      }
    },
    executeProtobuf(request: Uint8Array): Uint8Array {
      return executeBytes(binaryOperation, request);
    },
    executeProtoJson(request: Uint8Array): Uint8Array {
      return executeBytes(jsonOperation, request);
    },
  });
}
