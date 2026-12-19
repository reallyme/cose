// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

export { CoseErrorReason } from "./generated/reallyme/cose/v1/cose_pb.js";
export { createCose } from "./create-cose.js";
export { CoseBoundaryError } from "./wasm-contract.js";
export type { Cose, CoseWasmSource } from "./wasm-contract.js";
export { sign1WithCrypto } from "./sign-with-crypto.js";
export { create, fromBinary, toBinary } from "@bufbuild/protobuf";
