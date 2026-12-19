// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

export const abiPaths = ["crates/ffi/src/generated_contract/abi.rs", "crates/wasm/src/generated_contract/abi.rs",
  "packages/ts/src/wasm-loader.d.ts"];
const header = "// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited\n" +
  "// SPDX-License-Identifier: MIT OR Apache-2.0\n\n" +
  "// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.\n\n";
const jvm = '#[cfg(feature = "jvm-jni")]';

// The Rust compiler checks ABI, safety, lifetimes and parameter types. The
// source checker also binds argument names and the wasm-bindgen export name.
export function nativeAbi(schema) {
  const versions = [...schema.matchAll(/^\/\/ Mobile ABI version: ([1-9]\d*)$/gmu)];
  if (versions.length !== 1 || Number(versions[0][1]) > 0x7fff_ffff) throw new TypeError("Invalid mobile ABI version");
  const version = versions[0][1];
  const ffi = [header, "use crate::c_abi::{Callback, Input, Output, Receipt};", "use core::ffi::c_void;",
    jvm, "use jni::{objects::{JByteArray, JObject}, sys::{jboolean, jint}, EnvUnowned,};",
    "pub(crate) const ABI_VERSION: i32 = " + version + ";"];
  const wasm = [header, "use js_sys::Uint8Array;"];
  // The dynamically loaded module is untrusted until runtime validation.
  const loader = [header.trimEnd(), "", 'declare module "*reallyme_cose_wasm.js" {',
    "  const init: unknown;", "  export default init;"];
  const exports = new Set();
  const names = new Set();
  const modules = new Set();
  for (const line of schema.split("\n").filter(value => value.startsWith("// ABI "))) {
    const match = /^\/\/ ABI (c_abi|jni|wasm): (#\[wasm_bindgen\(js_name = \w+\)\] )?pub ((?:unsafe )?extern "(?:C|system)" )?fn (\w+)(<'local>)?\(([\w :*<>'&,]*)\) -> (\w+)$/u.exec(line);
    if (!match) throw new TypeError("Invalid ABI signature");
    const [, module, js, abi, name, lifetime, parameters, result] = match;
    if (names.has(name) || Boolean(js) !== (module === "wasm") ||
        (module === "wasm" && abi) || (module === "jni" && abi !== 'extern "system" ') ||
        (module === "c_abi" && !abi?.endsWith('extern "C" '))) throw new TypeError("Invalid ABI binding");
    if (js) {
      const symbol = /js_name = ([a-zA-Z_]\w*)/u.exec(js)?.[1];
      if (!symbol || exports.has(symbol)) throw new TypeError("Invalid WebAssembly export");
      exports.add(symbol);
      loader.push("  export const " + symbol + ": unknown;");
    }
    names.add(name);
    modules.add(module);
    const target = module === "wasm" ? "operation" : module;
    const checks = module === "wasm" ? wasm : ffi;
    if (module === "jni") checks.push(jvm);
    checks.push("const _: " + (lifetime ? "for<'local> " : "") + (abi ?? "") +
      "fn(" + parameters + ") -> " + result + " = crate::" + target + "::" + name + ";");
  }
  if (modules.size !== 3) throw new TypeError("Incomplete ABI contract");
  loader.push("}", "");
  return { version, files: new Map([[abiPaths[0], ffi.join("\n")], [abiPaths[1], wasm.join("\n")], [abiPaths[2], loader.join("\n")]]) };
}
