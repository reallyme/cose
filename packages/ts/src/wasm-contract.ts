// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from reallyme/cose/v1/cose.proto. Do not edit.

import type {
  CoseErrorReason,
  CoseOperationRequest,
  CoseOperationResponseV2,
  CoseSign1PrepareExternalRequest,
} from "./generated/reallyme/cose/v1/cose_pb.js";

/** Public failures retain only the generated reason, never the host exception. */
export class CoseBoundaryError extends Error {
  constructor(public readonly reason: CoseErrorReason) {
    super("COSE request failed");
    this.name = "CoseBoundaryError";
  }
}

export type Cose = Readonly<{
  executeOperation(request: Readonly<CoseOperationRequest>): CoseOperationResponseV2;
  executeProtobuf(request: Uint8Array): Uint8Array;
  executeProtoJson(request: Uint8Array): Uint8Array;
}>;

export type CoseWasmSource = BufferSource | URL | Request | Response | WebAssembly.Module;
export type CoseFactory = (source?: CoseWasmSource) => Promise<Cose>;
export type Sign1WithCrypto = (
  cose: Cose,
  request: Readonly<CoseSign1PrepareExternalRequest>,
  publicKey: Uint8Array,
  secretKey: Uint8Array,
) => Uint8Array;
