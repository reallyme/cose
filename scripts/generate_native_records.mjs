// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { nativeProjections } from "./generate_native_projections.mjs";
import { schemaMessageBodies } from "./schema_contract.mjs";
import { nativeAdapterBindings } from "./native_adapter_bindings.mjs";

const header = "// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited\n// SPDX-License-Identifier: MIT OR Apache-2.0\n\n// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.\n\n";
const title = (value) => value.toLowerCase().split("_").map((part) => part[0].toUpperCase() + part.slice(1)).join("");

function formattedFiles(files) {
  const directory=mkdtempSync(join(tmpdir(),"cose-native-contract-"));
  try {
    const paths=[...files.keys()].map((name)=>join(directory,name));
    for(const [name,source] of files) writeFileSync(join(directory,name),source);
    // One formatter process avoids multiplying toolchain startup cost for each
    // projection. Explicit paths and skip_children format every file once.
    const result=spawnSync("rustfmt",["--edition","2021","--config","skip_children=true",...paths],{encoding:"utf8"});
    if(result.status!==0 || result.error!==undefined) throw new TypeError("contract Rust formatting failed");
    return new Map([...files.keys()].map((name)=>[name,readFileSync(join(directory,name),"utf8")]));
  } finally {
    rmSync(directory,{recursive:true,force:true});
  }
}

// Native compatibility names are schema metadata. They carry no independent
// reason identities: the owner and every boundary retain the Buffa enum itself.
export function generateErrorAliases(schema) {
  const body = /enum CoseErrorReason \{([\s\S]*?)\n\}/u.exec(schema)?.[1];
  if (body === undefined) throw new TypeError("canonical error contract missing");
  const reason = [];
  const native = [];
  let aliases = [];
  let errors = [];
  for (const line of body.split("\n")) {
    const alias = /\/\/ Rust reason aliases: (.+)/u.exec(line);
    const error = /\/\/ Rust error alias: (\w+)/u.exec(line);
    if (alias !== null) aliases.push(...alias[1].split(", "));
    if (error !== null) errors.push(error[1]);
    const field = /^\s*COSE_ERROR_REASON_(\w+) = (\d+)(?:\s*\[[^\]]*\])?;/u.exec(line);
    if (field === null) continue;
    const target = title(field[1]);
    for (const name of aliases) {
      if (name !== target) reason.push(`    /// Compatibility spelling for the canonical reason.\n    pub const ${name}: Self = Self::${target};`);
    }
    for (const name of errors) native.push(`    /// Compatibility spelling; the generated reason is retained exactly.\n    pub const ${name}: Self = Self::from_reason(CoseErrorReason::${target});`);
    aliases = []; errors = [];
  }
  return {
    proto: `\n#[allow(non_upper_case_globals)]\nimpl CoseErrorReason {\n${reason.join("\n")}\n}\n`,
    native: header + `use crate::CoseError;\nuse reallyme_cose_proto::generated::proto::reallyme::cose::v1::CoseErrorReason;\n\n#[allow(non_upper_case_globals)]\nimpl CoseError {\n${native.join("\n")}\n}\n`,
  };
}

export function nativeContractFiles(root, schema, decodeProjection) {
  const directory=resolve(root,"crates/cose/src/generated_contract");
  const files=generateNativeRecords(schema, decodeProjection);
  for (const [name, source] of transportFiles(schema)) {
    if (files.has(name)) throw new TypeError("duplicate transport output");
    files.set(name, source);
  }
  for (const [file, code] of callbackChecks(schema)) files.set(file, code);
  for (const [file, code] of signatureChecks(schema)) {
    if (files.has(file)) throw new TypeError("conflicting Rust signature destination");
    files.set(file, code);
  }
  files.set("alias_checks.rs", aliasChecks(schema));
  files.set("sign1_verify.rs", sign1VerifyAdapters(schema));
  files.set("sign1_create.rs", sign1CreateAdapters(schema));
  files.set("error_aliases.rs",generateErrorAliases(schema).native);
  files.set("constants.rs",generateConstants(schema));
  return new Map([...formattedFiles(files)].map(([name,source])=>[resolve(directory,name),source]));
}

// Buffa emits every enum. This companion only projects native records and
// assembles modules. The orchestrator copies adapter syntax and applies rustfmt.
function generateNativeRecords(schema, decodeProjection) {
  const files = new Map();
  const modules = ["mod alias_checks;", "mod error_aliases;", "mod constants;", '#[cfg(feature="wire")]\npub use constants::CONSTANTS;', "pub use constants::values;"];
  for (const adapter of nativeAdapterBindings(schema)) {
    modules.push(moduleExports(adapter.module,adapter.name,adapter.core));
  }
  generateClosedValues(schema, files, modules);
  generateByteLimits(schema,files,modules);
  for (const projection of nativeProjections(schema, decodeProjection)) {
    if(files.has(`${projection.module}.rs`)) throw new TypeError("duplicate native declaration");
    files.set(`${projection.module}.rs`, header + projection.source);
    modules.push(moduleExports(projection.module, projection.name, false));
  }
  const declarations=[];
  const exports=new Map();
  for (const entry of modules) {
    const match=/^(#\[cfg\(feature="cose-crypto"\)\]\n)?mod (\w+);\n(?:#\[cfg\(feature="cose-crypto"\)\]\n)?pub use \w+::(\w+);$/u.exec(entry);
    if (match===null) {declarations.push(entry);continue;}
    const [,gate="",module,name]=match;
    declarations.push(`${gate}mod ${module};`);
    if (!exports.has(gate)) exports.set(gate,[]);
    exports.get(gate).push(`${module}::${name}`);
  }
  files.set("mod.rs", header + declarations.join("\n") + "\n" + [...exports].map(([gate,names])=>`${gate}pub use {${names.join(",")}};`).join("\n") + "\n");
  return files;
}

function generateConstants(schema) {
  const entries=[...schema.matchAll(/\/\/ Rust constant: ([a-z0-9_/]+\.rs)#(\w+): (i64|usize)(?:; feature: ([a-z-]+))?\n\s*\/\/ Value: (-?\d+)\n\s*(COSE_IMPLEMENTATION_CONSTANT_\w+) = \d+;/gu)];
  if (entries.length !== [...schema.matchAll(/\/\/ Rust constant:/gu)].length) {
    throw new TypeError("invalid Rust constant declaration");
  }
  const definitions=entries.map(([, ,name,type,feature,value])=>`    /// Public contract constant.\n${feature===undefined?"":`    #[cfg(feature="${feature}")]\n`}    pub const ${name}: ${type} = ${value};`).join("\n");
  const values=entries.map(([, , , , ,value,variant])=>`    (Wire::${variant}, ${value}),`).join("\n");
  const internal=[...schema.matchAll(/^\/\/ Rust internal limit: (\w+): usize = (\d+)(?:; feature: (cose-crypto))?$/gmu)];
  if (internal.length !== [...schema.matchAll(/^\/\/ Rust internal limit:/gmu)].length) {
    throw new TypeError("invalid internal limit declaration");
  }
  const limits=internal.map(([,name,value,feature])=>{
    const gate=feature===undefined?"":`    #[cfg(feature="${feature}")]\n`;
    return `${gate}    pub(crate) const ${name}: usize = ${value};`;
  }).join("\n");
  return header+`#[cfg(feature="wire")]\nuse reallyme_cose_proto::generated::proto::reallyme::cose::v1::CoseImplementationConstant as Wire;\n\n#[cfg(feature="wire")]\npub const CONSTANTS: &[(Wire,i64)] = &[\n${values}\n];\n\npub mod values {\n${definitions}\n${limits}\n}\n`;
}

function generateClosedValues(schema, files, modules) {
  const selectors = new Map([...schema.matchAll(/\/\/ Rust closed enum: (\w+)\nenum (\w+) /gu)].map(([, native, wire]) => [wire, native]));
  for (const [, native, wire, body] of schema.matchAll(/\/\/ Rust closed value: (\w+)\nmessage (\w+) \{([\s\S]*?)\n\}/gu)) {
    const fields = [...body.matchAll(/^\s*(\w+) (\w+) = \d+;/gmu)].map(([, type, name]) => ({wire:type, name, native:selectors.get(type)}));
    if (fields.some((field) => field.native === undefined)) throw new TypeError("closed value requires schema selectors");
    const module = native.replace(/([a-z0-9])([A-Z])/gu,"$1_$2").toLowerCase();
    const output = header + `use crate::CoseError;\nuse super::{${fields.map((field) => field.native).join(",")}};\nuse reallyme_cose_proto::generated::proto::reallyme::cose::v1::${wire} as Wire;\n\n/// Closed compatibility value generated from ${wire}.\n#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]\npub struct ${native} {\n${fields.map((field) => `    /// Schema field ${field.name}.\n    pub(crate) ${field.name}: ${field.native},`).join("\n")}\n}\n\nimpl TryFrom<&Wire> for ${native} {\n    type Error=CoseError;\n    fn try_from(value:&Wire)->Result<Self,Self::Error> {\n        Ok(Self {${fields.map((field) => `${field.name}: ${field.native}::try_from(value.${field.name})?`).join(",")}})\n    }\n}\n\nimpl From<${native}> for Wire {\n    fn from(value:${native})->Self {Self {${fields.map((field) => `${field.name}: value.${field.name}.into_wire()`).join(",")}}}\n}\n`;
    // EnumValue conversion composes the one generated closed-selector mapping.
    files.set(`${module}.rs`, output.replace(/value\.(\w+)\.into_wire\(\)/gu, (_, name) => `reallyme_cose_proto::generated::proto::reallyme::cose::v1::${fields.find((field) => field.name===name).wire}::from(value.${name}).into()`));
    modules.push(moduleExports(module,native,body.includes("Rust availability: core")));
  }
}

function generateByteLimits(schema, files, modules) {
  const match = /\/\/ Rust byte limits: (\w+)\nmessage (\w+) \{([\s\S]*?)\n\}/u.exec(schema);
  if (match === null) return;
  const [, native, wire, body] = match;
  const fields=[...body.matchAll(/\/\/ Rust maximum: (\w+)(?:; default: (\w+))?(; reject)?\n\s*uint64 (\w+) = \d+;/gu)].map(([,maximum,defaultValue,reject,name])=>({maximum,defaultValue:defaultValue??maximum,reject:reject!==undefined,name}));
  if (fields.length !== [...body.matchAll(/uint64 \w+ =/gu)].length) throw new TypeError("byte-limit ceiling metadata missing");
  const module=native.replace(/([a-z0-9])([A-Z])/gu,"$1_$2").toLowerCase();
  const output=header+`use crate::CoseError;\nuse super::values;\nuse reallyme_cose_proto::generated::proto::reallyme::cose::v1::${wire} as Wire;\n\n/// Checked native view of the sole portable byte-limit message.\n#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub struct ${native} {\n${fields.map((field)=>`    /// Schema-defined ceiling for ${field.name}.\n    pub ${field.name}:usize,`).join("\n")}\n}\nimpl Default for ${native} {\n    fn default()->Self {Self {${fields.map((field)=>`${field.name}:values::${field.defaultValue}`).join(",")}}}\n}\nimpl TryFrom<&Wire> for ${native} {\n    type Error=CoseError;\n    fn try_from(value:&Wire)->Result<Self,Self::Error> {\n${fields.filter(field=>field.reject).map(field=>`        if value.${field.name}>u64::try_from(values::${field.maximum}).map_err(|_|CoseError::ResourceLimitExceeded)? {return Err(CoseError::ResourceLimitExceeded);}`).join("\n")}\n        Ok(Self {\n${fields.map((field)=>`            ${field.name}:usize::try_from(value.${field.name}.min(u64::try_from(values::${field.maximum}).map_err(|_|CoseError::ResourceLimitExceeded)?)).map_err(|_|CoseError::ResourceLimitExceeded)?,`).join("\n")}\n        })\n    }\n}\n`;
  files.set(`${module}.rs`,output);modules.push(moduleExports(module,native,body.includes("Rust availability: core")));
}

function moduleExports(module,native,core) {
  const gate=core?"":'#[cfg(feature="cose-crypto")]\n';
  return `${gate}mod ${module};\n${gate}pub use ${module}::${native};`;
}

export function formattedTransports(schema) {
  return formattedFiles(transportFiles(schema));
}

// Built-in and injected capabilities share a dispatcher for each encoding.
// Selecting the input and provider together prevents a second admission path.
function transportFiles(schema) {
  const files = new Map();
  const seen = new Set();
  for (const line of schema.split("\n").filter(line => line.startsWith("// Rust transport adapter:"))) {
    const declaration = /^\/\/ Rust transport adapter: (api|wire)\.rs#([a-z][a-z0-9_]*) => (\w+) (\w+)(?: (\w+))?$/u.exec(line);
    if (!declaration) throw new TypeError("invalid transport declaration");
    const [, module, name, message, role, provider] = declaration;
    const file = module + "_transport.rs";
    const identity = module + "::" + name;
    if (seen.has(identity)) throw new TypeError("duplicate transport declaration");
    seen.add(identity);
    const { input, parameters, result, call, docs } = transportRoute(module, role, provider);
    if (message !== input || !schema.includes("message " + input + " {")) throw new TypeError("invalid transport message");
    const annotation = module === "api" ? "#[must_use]\n" : "";
    files.set(file, (files.get(file) ?? header) + "/// " + docs + "\n" + annotation +
      "pub fn " + name + "(" + parameters + ") -> " + result + " {\n    " + call + "\n}\n\n");
  }
  return files;
}

function transportRoute(module, role, provider) {
  const request = "CoseOperationRequest";
  const response = "CoseOperationResponseV2";
  if (provider === undefined && module === "wire") {
    const errors = "\n///\n/// # Errors\n/// Returns a generated error outcome for malformed, oversized or inconsistent input.";
    if (role === "error") return {
      input: "CoseError", parameters: "bytes: &[u8]", result: "Result<CoseErrorProto, " + response + ">",
      call: "decode_validated_error(bytes)", docs: "Decode an error and validate its branch and reason." + errors,
    };
    const paired = role === "paired";
    if (paired || role === "response") return {
      input: response, parameters: (paired ? "request: &CoseOperationRequest, " : "") + "bytes: &[u8]",
      result: "Result<" + response + ", " + response + ">",
      call: "crate::operation_contract::response_v2::" + (paired ? "decode_for_request(request, bytes)" : "decode(bytes)"),
      docs: (paired ? "Decode a response and verify its result branch matches the request." :
        "Validate a response independently. Use [`decode_operation_response_for_request`] to check request pairing.") + errors,
    };
  }
  const typed = role === "typed";
  const builtin = provider === "builtin";
  const callback = provider === "transport";
  if ((!typed && role !== "protobuf" && role !== "json") || (callback && !typed) ||
      (!builtin && !callback && provider !== "providers") || module !== (typed || !builtin ? "api" : "wire")) {
    throw new TypeError("invalid transport route");
  }
  const argument = typed ? "request" : role === "protobuf" ? "bytes" : "json";
  const type = typed ? "contract::CoseOperationRequest" : role === "protobuf" ? "&[u8]" : "&str";
  const target = role === "protobuf" ? "proto_with_providers" : typed ? "typed" : "json_with_providers";
  const capability = builtin ? "&crate::api::BuiltinProviders" : "providers";
  const format = typed ? "a generated request" : role === "protobuf" ? "bounded protobuf bytes" : "strict ProtoJSON";
  return {
    input: request,
    parameters: argument + ": " + type + (builtin ? "" : callback ? ", transport: &dyn ProviderTransport" : ", providers: &dyn OperationProviders"),
    result: typed ? "contract::CoseOperationResponseV2" : (builtin ? "" : "zeroize::") + "Zeroizing<Vec<u8>>",
    call: callback ? "execute_callback(request, transport)" :
      "crate::operation_contract::execute::execute_" + target + "(" + argument + ", " + capability + ")",
    docs: "Execute " + format + " with " + (builtin ? "built-in providers." : callback ?
      "provider callbacks scoped to this operation." : "caller-owned, non-exporting capabilities."),
  };
}

// Resolve payload mode from the request branch, never from an argument or
// caller-supplied flag. Each profile selects a closed set of borrowed inputs.
export function sign1CreateAdapters(schema) {
  const messages = schemaMessageBodies(schema);
  const requests = messages.get("CoseOperationRequest") ?? "";
  const results = messages.get("CoseOperationResult") ?? "";
  const fields = ["CoseSignatureAlgorithm algorithm = 1;", "bytes payload = 2;", "bytes private_key = 3;",
    "optional bytes kid = 4;", "CoseSign1Options options = 6;", "bytes external_aad = 7;"];
  for (const [name, required] of [
    ["CoseSign1CreateRequest", fields], ["CoseSign1CreateDetachedRequest", fields],
    ["CoseSign1CreateProfileRequest", ["CoseSign1CreateRequest request = 1;", "CoseProviderCapability capability = 4;"]],
    ["CoseSign1CreateResult", ["bytes cose_sign1 = 1;"]],
  ]) {
    const lines = new Set((messages.get(name) ?? "").split("\n").map(line => line.trim()));
    if (!required.every(field => lines.has(field))) throw new TypeError("incompatible Sign1 creation fields");
  }
  const adapters = [];
  for (const detached of [false, true]) {
    const base = detached ? "cose_sign1_detached" : "cose_sign1";
    const operation = detached ? "sign1_create_detached" : "sign1_create";
    const target = detached ? "create_detached_cose_sign1" : "create_cose_sign1";
    for (const profile of [false, true]) {
      const branch = operation + (profile ? "_profile" : "");
      const message = "CoseSign1Create" + (profile ? "Profile" : detached ? "Detached" : "") + "Request";
      const field = new RegExp("^((?:    // Rust adapter: generated_contract/sign1_create\\.rs#\\w+\\n)+)    " +
        message + " " + branch + " = (\\d+);$", "mu").exec(requests);
      if (!field || !results.includes("    CoseSign1CreateResult " + branch + " = " + field[2] + ";\n")) {
        throw new TypeError("unpaired Sign1 creation branch");
      }
      const variants = profile ? ["_with_signature_algorithm", "_with_signature_algorithm_and_external_aad",
        "_tagged", "_with_options", "_with_options_and_external_aad", "_with_signer"] : [""];
      const names = field[1].trim().split("\n").map(line => line.split("#")[1]);
      if (names.length !== variants.length || !variants.every(suffix => names.includes(base + suffix))) {
        throw new TypeError("inconsistent Sign1 creation adapters");
      }
      for (const name of names) {
        const suffix = name.slice(base.length);
        const provider = suffix === "_with_signer";
        const exact = suffix.startsWith("_with_signature_algorithm");
        const aad = provider || suffix.endsWith("_and_external_aad");
        const options = aad || suffix === "_with_options";
        const params = [provider ? "signer: &dyn CoseSigner" : exact ? "algorithm: CoseSignatureAlgorithm" : "alg: Algorithm", "payload: &[u8]"];
        if (!provider) params.push("private_key: &[u8]");
        params.push("kid: Option<&[u8]>");
        const args = params.map(parameter => parameter.split(":")[0]);
        if (aad) params.push("external_aad: &[u8]");
        if (options) params.push("options: CoseSign1EncodeOptions");
        args.push(aad ? "external_aad" : "&[]", options ? "options" : "CoseSign1EncodeOptions::" + (suffix === "_tagged" ? "tagged()" : "default()"));
        const constructor = provider ? "with_signer" : exact ? "with_signature_algorithm" : "new";
        const source = provider ? "a provider-owned key" : exact ? "an exact COSE registration" : "a signing primitive";
        adapters.push(`/// Create ${suffix === "_tagged" ? "tagged " : ""}COSE_Sign1 with ${detached ? "a detached" : "an attached"} payload and ${source}.
///
/// # Errors
/// Returns [\`CoseError\`] for invalid inputs, signing failures or encoding limits.
pub fn ${name}(${params.join(", ")}) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    ${target}(CoseSign1CreateInput::${constructor}(${args.join(", ")})?)
        .map(CoseSign1CreateOutput::into_zeroizing)
        .map_err(CoseFailure::into_native_error)
}`);
      }
    }
  }
  return header + adapters.join("\n\n") + "\n";
}

// Check the type visible to consumers, through the actual module re-exports.
// Identity has no conversion semantics and the constants allocate no storage.
export function aliasChecks(schema) {
  const proto = "reallyme_cose_proto::generated::proto::reallyme::cose::v1::";
  const checks = [];
  const seen = new Set();
  for (const line of schema.split("\n").filter(line => line.startsWith("// Rust alias:"))) {
    const match = /^\/\/ Rust alias: ((?:containers|iso18013|key|mac0|policy|sign1)\/[a-z_0-9]+|wire)\.rs#([A-Z]\w*) => (native|proto)\.([A-Z]\w*)(\.value)?$/u.exec(line);
    if (!match) throw new TypeError("invalid Rust alias");
    const [, file, alias, kind, name, oneof] = match;
    const module = file === "policy/typ" ? "policy::typ" : file.split("/")[0];
    const path = "crate::" + module + "::" + alias;
    if (seen.has(path)) throw new TypeError("duplicate Rust alias");
    seen.add(path);
    let target;
    if (oneof) {
      if (kind !== "proto" || name !== "CoseType" || !schema.includes("message CoseType {\n  oneof value {")) {
        throw new TypeError("invalid oneof alias");
      }
      target = proto + "cose_type::Value";
    } else if (kind === "proto") {
      if (!new RegExp("^(?:message|enum) " + name + " \\{", "mu").test(schema)) throw new TypeError("unknown protobuf alias");
      target = proto + name;
    } else if (name === "CoseError") {
      target = "crate::error::CoseError";
    } else {
      if (!new RegExp("^// Rust (?:closed enum|closed value|byte limits): " + name + "$", "mu").test(schema)) {
        throw new TypeError("unknown native alias");
      }
      target = "super::" + name;
    }
    const feature = module === "wire" ? "wire" : ["key", "policy::typ"].includes(module) ? undefined : "cose-crypto";
    const gate = feature ? '#[cfg(feature = "' + feature + '")]\n' : "";
    checks.push(gate + "const _: fn(" + path + ") -> " + target + " = core::convert::identity;");
  }
  return header + checks.join("\n") + "\n";
}

// Emit checks in the declaring module so private imports resolve exactly as
// they do for the adapter. No wrapper takes ownership of a secret argument.
export function signatureChecks(schema) {
  const outputs = new Map();
  const bindings = new Set();
  for (const [, path, owner, names] of schema.matchAll(/^\/\/ Rust value methods: ([\w/]+\.rs)#(\w+) => \w+: ([\w, ]+)$/gmu)) {
    for (const name of names.split(", ")) bindings.add(path + "#" + owner + "::" + name);
  }
  const requests = schemaMessageBodies(schema).get("CoseOperationRequest") ?? "";
  const operations = new Set([...requests.matchAll(/^    \/\/ Rust adapter: ([\w/]+\.rs#\w+)$/gmu)].map(match => match[1]));
  const lines = schema.split("\n");
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].startsWith("// Rust signatures:")) continue;
    const path = /^\/\/ Rust signatures: ([a-z0-9_]+\/[a-z0-9_]+\.rs)$/u.exec(lines[i])?.[1];
    if (!path) throw new TypeError("invalid Rust signature path");
    const file = "check_" + path.replace("/", "_");
    const checks = [];
    const aliases = new Map();
    const seen = new Set();
    while (lines[i + 1]?.startsWith("//   ")) {
      const match = /^\/\/   (?:\[(cose-crypto|wire)\] )?(?:([A-Z]\w*)::)?([a-z]\w*)\(([^()]*)\) -> (.+)$/u.exec(lines[++i]);
      if (!match) throw new TypeError("invalid Rust signature");
      const [, feature, owner, name, parameters, result] = match;
      const target = (owner ?? "self") + "::" + name;
      if (seen.has(target) || (!bindings.has(path + "#" + target) && !operations.has(path + "#" + name))) {
        throw new TypeError("duplicate or unbound Rust signature: " + target);
      }
      seen.add(target);
      const inputs = parameters ? parameters.split(", ").map((parameter, index) => {
        if (owner && !index && ["self", "mut self", "&self"].includes(parameter)) {
          return (parameter === "&self" ? "&" : "") + owner;
        }
        const type = /^(?:mut )?[a-z]\w*: (.+)$/u.exec(parameter)?.[1];
        if (!type) throw new TypeError("invalid Rust parameter");
        return type;
      }) : [];
      const output = owner ? result.replace(/\bSelf\b/gu, owner) : result;
      for (const type of [...inputs, output]) {
        if (!/^[\w&' :,<>[\]()]+$/u.test(type.replaceAll("[u8; 32]", "[u8]"))) throw new TypeError("invalid Rust adapter type");
      }
      const gate = feature ? '#[cfg(feature = "' + feature + '")]\n' : "";
      const signature = "fn(" + inputs.join(", ") + ") -> " + output;
      // Reuse complex function types across adapters with the same contract.
      if (!feature && inputs.length >= 2 && output.startsWith("Result<") && !aliases.has(signature)) {
        const alias = "Check" + (owner ?? "") + title(name);
        aliases.set(signature, alias);
        checks.push("type " + alias + " = " + signature + ";");
      }
      checks.push(gate + "const _: " + (aliases.get(signature) ?? signature) + " = " + target + ";");
    }
    if (!checks.length || outputs.has(file)) throw new TypeError("empty or duplicate Rust signature group");
    outputs.set(file, header + checks.join("\n") + "\n");
  }
  return outputs;
}

// The default registration is part of the provider contract. Keep it on the
// generated trait so implementations and borrowed callers see the same API.
function signerTrait(signatures) {
  function signature(name) {
    const declaration = signatures.get(name);
    if (!declaration) throw new TypeError("Missing signer callback " + name);
    return declaration;
  }
  if (signatures.size !== 3) throw new TypeError("Unexpected signer callback");
  return `/// Provider for signing with an application-owned or non-exportable key.
///
/// The provider receives the complete COSE \`Sig_structure\` and returns the
/// native signature representation expected for [\`Self::algorithm\`]: DER for
/// NIST ECDSA algorithms and fixed-width bytes for the other supported
/// algorithms. The COSE layer checks its encoding and converts that result
/// before it is emitted. The provider remains responsible for signing with
/// the intended key; this boundary cannot authenticate a signature without
/// the corresponding public key.
pub trait CoseSigner {
    /// Algorithm bound to the provider's key handle.
    ${signature("algorithm")};

    /// Exact COSE registration emitted for signatures from this provider.
    ///
    /// The default preserves the historical fully specified mappings. A
    /// provider that represents a WebAuthn-compatible P-256 key can override
    /// this method to return [\`CoseSignatureAlgorithm::Es256\`].
    ///
    /// # Errors
    ///
    /// Returns [\`CoseSignerError::UnsupportedAlgorithm\`] when the provider's
    /// crypto selector has no supported COSE signature registration.
    ${signature("cose_algorithm")} {
        CoseSignatureAlgorithm::from_crypto_algorithm(self.algorithm())
            .map_err(|_| CoseSignerError::UnsupportedAlgorithm)
    }

    /// Sign an exact COSE \`Sig_structure\` without exporting private key bytes.
    ///
    /// # Errors
    ///
    /// Returns a fixed [\`CoseSignerError\`] when the key, provider, algorithm,
    /// or backend cannot complete the operation.
    ${signature("sign")};
}

`;
}

// Exercise the trait as a borrowed object. The provider controls the lifetime
// of returned references, independently of temporary message and key slices.
export function callbackChecks(schema) {
  const files = new Map();
  const lines = schema.split("\n");
  const ports = new Set(lines.filter(line => line.startsWith("// Rust port: ")).map(line => line.slice("// Rust port: ".length)));
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].startsWith("// Rust callbacks:")) continue;
    const binding = /^\/\/ Rust callbacks: ([a-z_0-9/]+\.rs)#([A-Z]\w*)$/u.exec(lines[i]);
    if (!binding || !ports.delete(binding[1] + "#" + binding[2])) throw new TypeError("unknown callback port");
    const [, path, owner] = binding;
    const prefix = "// Rust port method: " + path + "#" + owner + ".";
    const methods = new Set(lines.filter(line => line.startsWith(prefix)).map(line => line.slice(prefix.length).split(" ")[0]));
    const checks = [];
    const signatures = new Map();
    while (lines[i + 1]?.startsWith("//   ")) {
      const row = /^\/\/   ([a-z]\w*)\(([^()]*)\) -> ([\w&' :,<>[\]();]+)$/u.exec(lines[++i]);
      if (!row || !methods.delete(row[1])) throw new TypeError("unknown callback method");
      const [, method, parameters, result] = row;
      signatures.set(method, "fn " + method + "(&self" + (parameters ? ", " + parameters : "") + ") -> " + result);
      const args = [];
      const types = ["&'a dyn " + owner];
      for (const input of parameters ? parameters.split(", ") : []) {
        const parameter = /^(_?[a-z]\w*): ([\w&' :<>[\]]+)$/u.exec(input);
        if (!parameter) throw new TypeError("invalid callback argument");
        args.push(parameter[1].replace(/^_/u, ""));
        types.push(parameter[2]);
      }
      if (result.replaceAll("[u8; 32]", "").includes(";")) throw new TypeError("invalid callback result");
      const output = result.replaceAll("&", "&'a ").replaceAll("'_", "'a");
      const alias = "Check" + owner + title(method);
      checks.push("type " + alias + " = for<'a> fn(" + types.join(", ") + ") -> " + output + ";\n" +
        "const _: " + alias + " = |" + ["provider", ...args].join(", ") + "| provider." + method + "(" + args.join(", ") + ");");
    }
    const file = "callback_" + owner.replace(/([a-z0-9])([A-Z])/gu, "$1_$2").toLowerCase() + ".rs";
    if (!checks.length || methods.size || files.has(file)) throw new TypeError("incomplete callback checks");
    const declaration = owner === "CoseSigner" ? signerTrait(signatures) : "";
    files.set(file, header + declaration + checks.join("\n") + "\n");
  }
  if (ports.size) throw new TypeError("missing callback checks");
  return files;
}

export function sign1VerifyAdapters(schema) {
  const messages = schemaMessageBodies(schema);
  const requests = messages.get("CoseOperationRequest") ?? "";
  const results = messages.get("CoseOperationResult") ?? "";
  const methods = [];
  for (const chain of [false, true]) {
    const field = chain ? "sign1_verify_x5chain" : "sign1_verify_profile";
    const result = chain ? "CoseSign1X5ChainResult" : "CoseSign1VerifyResult";
    const match = new RegExp("^((?:    // [^\\n]*\\n)+)    CoseSign1VerifyProfileRequest " + field + " = (\\d+);$", "mu").exec(requests);
    if (!match || !results.includes("    " + result + " " + field + " = " + match[2] + ";\n")) {
      throw new TypeError("unpaired Sign1 verification branch");
    }
    const declarations = [...match[1].matchAll(/^    \/\/ Rust adapter: generated_contract\/sign1_verify\.rs#(\w+)$/gmu)].map(row => row[1]);
    const names = new Set(declarations);
    if (names.size !== declarations.length) throw new TypeError("duplicate Sign1 verification adapter");
    for (const detached of chain ? [false] : [false, true]) {
      const base = chain ? "cose_verify1_with_x5chain" : detached ? "cose_verify1_detached" : "cose_verify1";
      const suffixes = chain ? ["", "_and_exact_algorithm"] :
        ["", "_with_metadata", "_with_policy", "_with_policy_and_external_aad", "_with_exact_algorithm"];
      for (const suffix of suffixes) {
        if (!names.delete(base + suffix)) throw new TypeError("missing Sign1 verification adapter");
        const params = ["cose_bytes: &[u8]"];
        if (detached) params.push("payload: &[u8]");
        const aad = !chain && (suffix.endsWith("_aad") || suffix.endsWith("_exact_algorithm"));
        const policy = chain || aad || suffix === "_with_policy";
        if (aad) params.push("external_aad: &[u8]");
        if (policy) params.push("policy: &CosePolicy");
        params.push("public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, " + (chain ? "&[Vec<u8>]" : "&[u8]") + ") -> Option<Vec<u8>>");
        const args = detached ? "cose_bytes, payload" : "cose_bytes";
        let output = detached ? "VerifiedDetachedCoseSign1" : "VerifiedCoseSign1";
        let body;
        if (chain) {
          output = "VerifiedCoseSign1WithX5Chain";
          body = (suffix ? "verify_cose_sign1_x5chain" : base + "_and_exact_algorithm") + "(cose_bytes, policy, public_key_resolver)";
        } else if (suffix === "_with_exact_algorithm") {
          const target = detached ? "verify_detached_cose_sign1" : "verify_cose_sign1";
          const input = detached ? "CoseSign1DetachedVerifyInput" : "CoseSign1VerifyInput";
          body = target + "(" + input + "::new(" + args + ", external_aad, policy), " +
            "|algorithm, kid| resolved_key(public_key_resolver(algorithm, kid)),).map_err(CoseFailure::into_native_error)";
        } else {
          body = base + "_with_exact_algorithm(" + args + ", " + (aad ? "external_aad" : "&[]") + ", " +
            (policy ? "policy" : "&CosePolicy::default()") + ", public_key_resolver)";
          if (!suffix) {
            output = detached ? "()" : "Zeroizing<Vec<u8>>";
            body += detached ? ".map(|_| ())" : ".map(|verified| verified.payload)";
          }
        }
        const docs = chain ? `Verify an attached COSE_Sign1 with a bounded RFC 9360 certificate chain.
///
/// The resolver must validate trust, the exact registration and the leaf key
/// from the first certificate. This key-only callback owns that binding.
/// Unprotected chains require explicit policy approval and are outside the signature.` :
          `Verify COSE_Sign1 with ${detached ? "a detached" : "an attached"} payload.
///
/// Authorize the exact COSE registration and protected kid together. A common
/// primitive does not make registrations such as ES256 and ESP256 interchangeable.`;
        methods.push(`/// ${docs}
///
/// # Errors
/// Returns [\`CoseError\`] for invalid input, policy, trust resolution, key or signature.
pub fn ${base}${suffix}(${params.join(", ")}) -> Result<${output}, CoseError> { ${body} }`);
      }
    }
    if (names.size) throw new TypeError("unknown Sign1 verification adapter");
  }
  return header + methods.join("\n\n") + "\n";
}
