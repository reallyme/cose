// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {spawnSync} from "node:child_process";
import {cpSync,mkdirSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {dirname,join,resolve} from "node:path";
import { decodeRustProjection, encodeProjectionInventory } from "./gen/publication.mjs";
import test from "node:test";
import {checkFreshness,generate,generatedPaths,filesUnder} from "./generate_cose_contract.mjs";
import {nativeAdapterBindings} from "./native_adapter_bindings.mjs";

function fixture(callback) {
  const root=mkdtempSync(join(tmpdir(),"cose-generation-test-"));
  try {
    for(const path of ["buf.yaml","buf.gen.yaml","rust-toolchain.toml","crates/proto/proto","tools/proto"]) {
      mkdirSync(dirname(join(root,path)),{recursive:true});
      cpSync(path,join(root,path),{recursive:true});
    }
    callback(root);
  } finally {rmSync(root,{recursive:true,force:true});}
}
function snapshot(root) {
  return generatedPaths.flatMap(path=>path.endsWith(".rs")?[path]:filesUnder(root,path))
    .map(path=>[path,readFileSync(join(root,path),"utf8")]);
}

test("native generation is repeatable and freshness cannot repair its evidence",()=>fixture(root=>{
  generate(root);
  const first=snapshot(root);
  generate(root);
  assert.deepEqual(snapshot(root),first);
  assert.doesNotThrow(()=>checkFreshness(root));
  const path="crates/proto/src/generated/buffa/reallyme.cose.v1.cose.rs";
  const changed=readFileSync(join(root,path),"utf8")+"\n// stale output\n";
  writeFileSync(join(root,path),changed);
  assert.throws(()=>checkFreshness(root),/stale generated contract/u);
  assert.equal(readFileSync(join(root,path),"utf8"),changed);
}));

test("regeneration removes stale orphan files from generated directories",()=>fixture(root=>{
  generate(root);
  const orphan=join(root,"crates/cose/src/generated_contract/orphan_stale.rs");
  writeFileSync(orphan,"// orphan\n");
  assert.throws(()=>checkFreshness(root),/generated contract file set differs/u);
  generate(root);
  assert.doesNotThrow(()=>checkFreshness(root));
}));

test("a matching inventory digest cannot authorize a modified SDK projection",()=>fixture(root=>{
  generate(root);
  const inventory=join(root,"gen/projections/cose.json");
  const data=JSON.parse(readFileSync(inventory,"utf8"));
  const entry=data.outputs.find(([path])=>path.endsWith("/Sign1Contract.swift"));
  assert.ok(entry);
  const target=join(root,entry[0]);
  const changed=readFileSync(target,"utf8")+"\n// stale output\n";
  writeFileSync(target,changed);
  entry[1]=createHash("sha256").update(changed).digest("hex");
  const altered=JSON.stringify(data,null,2)+"\n";
  writeFileSync(inventory,altered);
  assert.throws(()=>checkFreshness(root),/stale generated contract/u);
  assert.equal(readFileSync(inventory,"utf8"),altered);
  assert.equal(readFileSync(target,"utf8"),changed);
}));

test("native selectors fail closed for incomplete cleanup and shadowed JSON policy",()=>fixture(root=>{
  const config=readFileSync(join(root,"buf.gen.yaml"),"utf8");
  for(const changed of [
    config.replace("unknown_fields=false","unknown_fields=true"),
    config.replace("zeroize_in=.reallyme.cose.v1","zeroize_in=.reallyme.cose.missing"),
    config.replace("json_policy_type=crate::SecretBytes","json_policy_type=other::SecretBytes"),
  ]) {
    writeFileSync(join(root,"buf.gen.yaml"),changed);
    assert.throws(()=>generate(root),/generation command failed/u);
  }
}));

test("a wrong generator version fails before writing output",()=>fixture(root=>{
  const bin=join(root,"bin");mkdirSync(bin);
  writeFileSync(join(bin,"protoc-gen-reallyme-buffa"),'#!/bin/sh\nprintf "%s\\n" "protoc-gen-reallyme-buffa 0.9.2"\n',{mode:0o755});
  const result=spawnSync(process.execPath,[resolve("scripts/generate_cose_contract.mjs")],{
    cwd:root,encoding:"utf8",env:{...process.env,PATH:`${bin}:${process.env.PATH}`},
  });
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/unsupported generator name or version/u);
  assert.deepEqual(filesUnder(root,"crates/proto/src/generated"),[]);
}));

test("Buffa alone emits every native enum, with formatting as the only transformation",()=>fixture(root=>{
  const result=spawnSync("buf",["generate","--path","crates/proto/proto/reallyme"],{cwd:root,encoding:"utf8"});
  assert.equal(result.status,0,result.stderr);
  const schema=readFileSync(join(root,"crates/proto/proto/reallyme/cose/v1/cose.proto"),"utf8");
  const bindings=nativeAdapterBindings(schema);
  assert.equal(bindings.length,24);
  const paths=bindings.map(value=>join(root,"crates/proto/src/generated/buffa",value.file));
  const formatted=spawnSync("rustfmt",["--edition","2021","--config","skip_children=true",...paths],{encoding:"utf8"});
  assert.equal(formatted.status,0,formatted.stderr);
  const original=paths.map(path=>readFileSync(path));
  generate(root);
  for(const [index,adapter] of bindings.entries()) {
    assert.deepEqual(readFileSync(join(root,"crates/cose/src/generated_contract",adapter.file)),original[index]);
  }
}));

test("Buffa rejects incomplete selectors and borrowed callbacks before replacing output",()=>fixture(root=>{
  generate(root);
  const original=snapshot(root);
  const path=join(root,"crates/proto/proto/reallyme/cose/v1/cose.proto");
  const schema=readFileSync(path,"utf8");
  for(const changed of [
    schema.replace("COSE_SIGNATURE_ALGORITHM_ES384 = 212;","COSE_SIGNATURE_ALGORITHM_ES384 = 212;\n  COSE_SIGNATURE_ALGORITHM_ANOTHER = 299;"),
    schema.replace("COSE_CONTENT_MODE_DETACHED = 2;","COSE_CONTENT_MODE_DETACHED = 2;\n  COSE_CONTENT_MODE_ANOTHER = 3;"),
    schema.replace("CoseEcdsaPrehash ecdsa_prehash = 2;","CoseEcdsaPrehash ecdsa_prehash = 2;\n    CoseOpaqueBytes another = 3;"),
    schema.replace("message CoseEcdsaPrehash {","message CoseEcdsaPrehash {\n  bytes another_digest = 20;"),
    schema.replace('port: "VerificationKey"','port: "MissingPort"'),
    schema.replace('path: "digest"','path: "missing"'),
    schema.replace("identifier: -35","identifier: -7"),
  ]) {
    assert.notEqual(changed,schema);
    writeFileSync(path,changed);
    assert.throws(()=>generate(root),/generation command failed/u);
    assert.deepEqual(snapshot(root),original);
  }
}));

test("vector projections follow the fixture schema and cannot drift independently", () => fixture(root => {
  generate(root);
  const schema = join(root, "tools/proto/reallyme/cose/vectors/v1/vectors.proto");
  const initial = readFileSync(schema, "utf8");
  const audit = join(root, "tools/vector-audit/src/vector_contract.rs");
  const writer = join(root, "tools/vector-goldens/src/vector_contract.rs");
  const publicInventory = readFileSync(join(root, "gen/projections/cose.json"));
  const before = readFileSync(audit, "utf8");
  assert.doesNotMatch(before, /serde::Serialize|to_vec_pretty/u);
  assert.doesNotMatch(readFileSync(writer, "utf8"), /struct Manifest/u);
  writeFileSync(audit, before + "\n// drift\n");
  assert.throws(() => checkFreshness(root), /stale generated contract: tools\/vector-audit/u);
  writeFileSync(audit, before);
  writeFileSync(schema, initial.replace("message Sign1Case {", "message Sign1Case {\n  optional bool extra = 14;"));
  assert.throws(() => checkFreshness(root), /stale generated contract: tools\/vector-audit/u);
  generate(root);
  for (const path of [audit, writer]) assert.match(readFileSync(path, "utf8"), /extra: Option<bool>/u);
  assert.deepEqual(readFileSync(join(root, "gen/projections/cose.json")), publicInventory);
  writeFileSync(schema, initial.replace("required string kid_hex", "required bytes kid_hex"));
  const generated = snapshot(root);
  assert.throws(() => generate(root), /unsupported vector field type/u);
  assert.deepEqual(snapshot(root), generated);
}));

test("publication tooling reproduces its reader and rejects edited output and unsupported schema changes", () => fixture(root => {
  generate(root);
  const output = join(root, "scripts/gen/publication.mjs");
  const expected = readFileSync(output, "utf8");
  assert.equal(expected, readFileSync(new URL("./gen/publication.mjs", import.meta.url), "utf8"));
  writeFileSync(output, expected + "\n// drift\n");
  assert.throws(() => checkFreshness(root), /stale generated contract: scripts\/gen\/publication/u);
  const schema = join(root, "tools/proto/reallyme/cose/publication/v1/publication.proto");
  writeFileSync(schema, readFileSync(schema, "utf8").replace("string digest", "bytes digest"));
  assert.throws(() => generate(root), /unsupported publication field/u);
  assert.equal(readFileSync(output, "utf8"), expected + "\n// drift\n");
}));

test("publication evidence checks nested workflow IDs, Cargo visibility and Swift dependency tuples", async () => {
  const { decodeArtifact, decodeCargoMetadata, decodeSwiftPackage } = await import("./gen/publication.mjs");
  const artifact = { name: "release", id: 1, size_in_bytes: 5, expired: false, digest: "digest",
    workflow_run: { id: 2, head_sha: "commit", head_branch: "main" } };
  assert.equal(decodeArtifact(JSON.stringify(artifact)).workflow_run.id, 2);
  for (const id of ["2", 1.5, -1, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => decodeArtifact(JSON.stringify({ ...artifact, workflow_run: { ...artifact.workflow_run, id } })), TypeError);
  }
  const pkg = { name: "sample", version: "1.0.0", dependencies: [], manifest_path: "Cargo.toml" };
  const cargo = publish => decodeCargoMetadata(JSON.stringify({ packages: [{ ...pkg, publish }], target_directory: "target" }));
  assert.deepEqual(cargo([]).packages[0].publish, []);
  assert.equal(cargo(null).packages[0].publish, null);
  for (const invalid of [undefined, true, [false]]) assert.throws(() => cargo(invalid), TypeError);
  const swift = target => decodeSwiftPackage(JSON.stringify({ products: [], targets: [
    { name: "SDK", type: "regular", dependencies: [{ target }] },
  ] }));
  assert.equal(swift(["FFI", null]).targets[0].dependencies[0].target[0], "FFI");
  assert.throws(() => swift("FFI"), TypeError);
});

test("projection inventories preserve ordered path and digest pairs", () => {
  const sha256 = "a".repeat(64);
  const item = { path: "src/a.proto", sha256 };
  const record = { version: 1, inputs: [item], outputs: [{ ...item, path: "gen/a.rs" }] };
  assert.equal(encodeProjectionInventory(record), JSON.stringify({
    version: 1, inputs: [[item.path, sha256]], outputs: [["gen/a.rs", sha256]],
  }, null, 2) + "\n");
  for (const inputs of [[], [item, item], [item, { ...item, path: "a" }], [{ ...item, path: "../a" }],
    [{ ...item, sha256: "0" }], [{ ...item, extra: 1 }], [null], Array(1)]) {
    assert.throws(() => encodeProjectionInventory({ ...record, inputs }), TypeError);
  }
  assert.throws(() => encodeProjectionInventory({ ...record, version: 2 }), TypeError);
});

test("native projections reject unknown annotations and malformed field metadata", () => {
  const field = { name: "id", visibility: "internal" };
  const value = { binding: "types.rs#Id", message: "Id", fields: [field] };
  assert.deepEqual(decodeRustProjection(JSON.stringify(value)), value);
  for (const extra of [{ width: -1 }, { width: 2 ** 32 }, { accessor: {} }, { sources: [1] }, { typo: true }]) {
    assert.throws(() => decodeRustProjection(JSON.stringify({ ...value, fields: [{ ...field, ...extra }] })), TypeError);
  }
});

test("RSA fixture serialization preserves released bytes and rejects shape drift", () => {
  const result = spawnSync("python3", ["-B", "-c", `
import json
from pathlib import Path
from scripts.gen.rsa_vectors import encode_rsa_vectors

source = Path("crates/cose/tests/fixtures/rsa.json").read_bytes()
record = json.loads(source)
if encode_rsa_vectors(record).encode() != source:
    raise AssertionError("fixture changed")
for change in ({"registration": True}, {"wrong_mgf_signature": 0}, {"unused": ""}):
    try:
        encode_rsa_vectors({**record, "cases": [{**record["cases"][0], **change}]})
    except ValueError:
        continue
    raise AssertionError("invalid case accepted")
`], { cwd: new URL("../", import.meta.url), encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
});
