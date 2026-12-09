// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// wasm-bindgen writes the runtime module and its concrete declarations to dist.
declare module "*reallyme_cose_wasm.js" {
  const init: unknown;
  export default init;
  export const executeOperation: unknown;
  export const executeOperationJson: unknown;
}
