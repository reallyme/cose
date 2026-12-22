#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readDescriptor } from "./generate_descriptor_reader.mjs";
import { publicationReader, publicationPath } from "./generate_publication.mjs";
import { hookState, hookStatePath } from "./generate_hook_state.mjs";
import { vectorContracts, vectorPaths } from "./generate_vector_contracts.mjs";
import { abiPaths, nativeAbi } from "./generate_native_abi.mjs";
import { createRequire } from "node:module";
import { createHash } from "node:crypto";
import { errorPaths, mobileErrors } from "./generate_mobile_errors.mjs";
import {spawnSync} from "node:child_process";
import {sdkPaths,sign1Models} from "./generate_sdk_sign1.mjs";
import {statSync,cpSync,existsSync,mkdirSync,mkdtempSync,readdirSync,readFileSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {dirname,join,resolve} from "node:path";
import {fileURLToPath} from "node:url";
import {generateErrorAliases,nativeContractFiles} from "./generate_native_records.mjs";
import {nativeAdapterBindings} from "./native_adapter_bindings.mjs";
import {equalityExtensions} from "./schema_contract.mjs";

const inventoryPath = "gen/projections/cose.json";
export const generatedPaths = [
  inventoryPath,
  ...vectorPaths,
  hookStatePath,
  publicationPath,
  ...abiPaths,
  ...errorPaths,
  ...sdkPaths,
  "crates/proto/src/generated", "crates/proto/src/contract_extensions.rs",
  "crates/cose/src/generated_contract",
];
const schemaPath = "crates/proto/proto/reallyme/cose/v1/cose.proto";

function run(command,args,cwd) {
  const result=spawnSync(command,args,{cwd,encoding:"utf8"});
  if(result.error!==undefined || result.status!==0) throw new TypeError(`contract generation command failed: ${command}\n${result.stderr ?? ""}`);
  return result.stdout.trim();
}

export function checkGeneratorVersions(root) {
  for(const [tool,version] of [
    ["buf","1.76.0"],
    ["protoc-gen-reallyme-buffa","protoc-gen-reallyme-buffa 0.1.5"],
    ["protoc-gen-reallyme-buffa-packaging","protoc-gen-reallyme-buffa-packaging 0.1.5"],
  ]) {
    if(run(tool,["--version"],root)!==version) throw new TypeError(`unsupported generator name or version: ${tool}`);
  }
}

export function filesUnder(root,path) {
  if(!existsSync(join(root,path))) return [];
  if(statSync(join(root,path)).isFile()) return [path];
  return readdirSync(join(root,path),{withFileTypes:true}).flatMap(entry=>
    entry.isDirectory()?filesUnder(root,join(path,entry.name)):[join(path,entry.name)]);
}

// This inventory binds the public cose.proto projections only. Both the SDK
// and independent tool codecs are regenerated and compared by checkFreshness.
export function projectionInventory(root, readSource, encode = createRequire(import.meta.url)("./gen/publication.mjs").encodeProjectionInventory) {
  const scripts = [
    "generate_cose_contract", "generate_mobile_errors", "generate_native_abi", "generate_native_projections",
    "generate_native_records", "generate_sdk_sign1", "native_adapter_bindings",
    "schema_contract", "release-readiness/operation-contract-routing",
  ].map(name => "scripts/" + name + ".mjs");
  const inputs = [
    "buf.yaml", "buf.gen.yaml", "rust-toolchain.toml", ...scripts,
    ...filesUnder(root, "crates/proto/proto").filter(path => path.endsWith(".proto")),
  ];
  const outputs = [
    ...abiPaths, ...sdkPaths, ...errorPaths, "crates/proto/src/contract_extensions.rs",
    ...filesUnder(root, "crates/cose/src/generated_contract"),
  ];
  const entries = paths => paths.sort().map(path => ({
    path, sha256: createHash("sha256").update(readSource(path)).digest("hex"),
  }));
  return encode({ version: 1, inputs: entries(inputs), outputs: entries(outputs) });
}

function writeProjectionInventory(root, encode) {
  const data = projectionInventory(root, path => {
    const source = path.startsWith("scripts/") ? new URL("../" + path, import.meta.url) : join(root, path);
    return readFileSync(source);
  }, encode);
  mkdirSync(dirname(join(root, inventoryPath)), { recursive: true });
  writeFileSync(join(root, inventoryPath), data);
}

function generateInPlace(root) {
  checkGeneratorVersions(root);
  run("buf",["lint"],root);
  run("buf", ["lint", "tools/proto"], root);
  run("buf",["generate","--path","crates/proto/proto/reallyme"],root);
  const schema=readFileSync(join(root,schemaPath),"utf8");
  // These are schema-derived compatibility projections, not edits to Buffa
  // output. Keeping the companion separate makes regeneration auditable.
  const extensions=`// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto; this companion does not modify Buffa output.

use crate::generated::proto::reallyme::cose::v1::{CoseOperationRequest,CoseErrorReason,CoseSign1Options,CoseType,cose_type};

/// Canonical protobuf package of the operation contract.
pub const COSE_PROTO_PACKAGE: &str = <CoseOperationRequest as buffa::MessageName>::PACKAGE;
${generateErrorAliases(schema).proto}
${equalityExtensions(schema)}
`;
  const describe = (...paths) => readDescriptor(run("buf", [
    "build", ...paths, "--as-file-descriptor-set", "--exclude-imports", "--exclude-source-info", "-o", "-#format=json",
  ], root));
  const descriptor = describe();
  const tools = describe("tools/proto").file;
  const hooks = tools.filter(file => file.package === "reallyme.cose.hooks.v1");
  if (hooks.length !== 1) throw new TypeError("expected one hook installation schema");
  const publication = tools.filter(file => file.package === "reallyme.cose.publication.v1");
  // Bootstrap from the staged descriptors so clean regeneration never
  // consumes an existing checkout's reader or inventory encoder.
  const binding = join(root, publicationPath);
  mkdirSync(dirname(binding), { recursive: true });
  writeFileSync(binding, publicationReader({ file: publication }));
  const { decodeRustProjection, encodeProjectionInventory } = createRequire(import.meta.url)(binding);
  const files = nativeContractFiles(root, schema, decodeRustProjection);
  files.set(join(root, hookStatePath), hookState(hooks[0]));
  const vectors = tools.filter(file => file !== hooks[0] && file !== publication[0]);
  for (const [path, source] of vectorContracts({ file: vectors })) files.set(join(root, path), source);
  for(const [path,source] of mobileErrors(descriptor)) files.set(join(root,path),source);
  const abi=nativeAbi(schema);
  for(const [path,source] of abi.files) files.set(join(root,path),source);
  for(const [path,source] of sign1Models(descriptor,abi.version,schema)) files.set(join(root,path),source);
  for(const adapter of nativeAdapterBindings(schema)) {
    const source=join(root,"crates/proto/src/generated/buffa",adapter.file);
    const bytes=readFileSync(source);
    if(!bytes.toString("utf8").startsWith("// @generated by reallyme-buffa-codegen 0.1.5.")) throw new TypeError("native adapter must be emitted by pinned Buffa");
    files.set(join(root,"crates/cose/src/generated_contract",adapter.file),bytes);
    rmSync(source);
  }
  files.set(join(root,"crates/proto/src/contract_extensions.rs"),extensions);
  for(const [path,source] of files) {mkdirSync(dirname(path),{recursive:true});writeFileSync(path,source);}
  const rust=generatedPaths.flatMap(path=>path.endsWith(".rs")?[path]:filesUnder(root,path)).filter(path=>path.endsWith(".rs"));
  run("rustfmt",["--edition","2021","--config","skip_children=true",...rust],root);
  writeProjectionInventory(root, encodeProjectionInventory);
}

function inStaging(root,callback) {
  const temporary=mkdtempSync(join(tmpdir(),"cose-contract-freshness-"));
  try {
    for(const path of ["buf.yaml","buf.gen.yaml","rust-toolchain.toml","crates/proto/proto","tools/proto"]) {
      mkdirSync(dirname(join(temporary,path)),{recursive:true});
      cpSync(join(root,path),join(temporary,path),{recursive:true});
    }
    generateInPlace(temporary);
    callback(temporary);
  } finally {rmSync(temporary,{recursive:true,force:true});}
}

export function generate(root) {
  inStaging(root,temporary=>{
    // Validate the complete native generation before replacing any checked-in
    // artifact. A bad selector or companion cannot leave partly updated output.
    const outputs=generatedPaths.flatMap(path=>path.endsWith(".rs")?[path]:filesUnder(temporary,path))
      .map(path=>[path,readFileSync(join(temporary,path))]);
    const wanted=new Set(outputs.map(([path])=>path));
    for(const path of generatedPaths) {
      if(path.endsWith(".rs")) continue;
      for(const existing of filesUnder(root,path)) {
        if(!wanted.has(existing)) rmSync(join(root,existing),{force:true});
      }
    }
    for(const [path,bytes] of outputs) {
      mkdirSync(dirname(join(root,path)),{recursive:true});writeFileSync(join(root,path),bytes);
    }
  });
}

export function checkFreshness(root) {
  inStaging(root,temporary=>{
    for(const path of generatedPaths) {
      const wanted=path.endsWith(".rs")?[path]:filesUnder(temporary,path).sort();
      const actual=path.endsWith(".rs")?[path]:filesUnder(root,path).sort();
      if(JSON.stringify(wanted)!==JSON.stringify(actual)) throw new TypeError("generated contract file set differs");
      for(const file of wanted) {
        if(!readFileSync(join(temporary,file)).equals(readFileSync(join(root,file)))) throw new TypeError(`stale generated contract: ${file}`);
      }
    }
  });
}

if(process.argv[1]!==undefined && resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  const args=process.argv.slice(2);
  if(args.length>1 || (args.length===1 && args[0]!=="--check")) throw new TypeError("unsupported generation mode");
  if(args[0]==="--check") checkFreshness(process.cwd()); else generate(process.cwd());
}
