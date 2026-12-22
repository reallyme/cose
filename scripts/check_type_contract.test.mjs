// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {readFileSync} from "node:fs";
import test from "node:test";
import {assertCompleteTypeContract} from "./check_type_contract.mjs";
import {generateErrorAliases} from "./generate_native_records.mjs";
import {nativeProjections} from "./generate_native_projections.mjs";
import {nativeAdapterBindings} from "./native_adapter_bindings.mjs";
import {equalityExtensions,schemaMessageBodies,schemaScalarClassifications} from "./schema_contract.mjs";
import {assertGuardedBuffaContract} from "./check_buffa_contract.mjs";

const files=execFileSync("git",["ls-files","-z"],{encoding:"utf8"}).split("\0").filter(Boolean);
const path="crates/proto/proto/reallyme/cose/v1/cose.proto";
const schema=readFileSync(path,"utf8");
function check(changes=new Map()) {assertCompleteTypeContract({readText:(path)=>changes.get(path)??readFileSync(path,"utf8"),loadTrackedFiles:()=>[...new Set([...files,...changes.keys()])],fail:(message)=>assert.fail(message)});}

test("all public native types and provider methods are schema-reachable",()=>check());
test("Buffa policy checks run without generator executables",()=>{
  const checker=new URL("./check_buffa_contract.mjs",import.meta.url).href;
  const source=`
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {assertGuardedBuffaContract} from ${JSON.stringify(checker)};
assertGuardedBuffaContract({
  root:process.cwd(),readText:(path)=>readFileSync(path,"utf8"),
  fail:(message)=>assert.fail(message),assertWorkflowRunStep:()=>{},
},false);
`;
  assert.doesNotThrow(()=>execFileSync(process.execPath,["--input-type=module","--eval",source],{
    encoding:"utf8",env:{...process.env,PATH:""},
  }));
});
test("certificate results bind the live verification port and selected DER together",()=>{
  const selection=nativeProjections(schema).find(value=>value.name==="CertificateSelection");
  assert.match(selection.source,/pub key: &'a dyn crate::containers::VerificationKey/u);
  assert.match(selection.source,/pub end_entity_der: &'a \[u8\]/u);
  for(const changed of [
    schema.replace('"port":"VerificationKey"','"port":"CertificateValidator"'),
    schema.replace('message CoseProviderCertificateResult {\n  CoseWorkingKey key','message CoseProviderCertificateResult {\n  bytes key'),
    schema.replace('bytes end_entity_der = 2;', 'bytes selected_der = 2;'),
    schema.replace('bytes end_entity_der = 2;', 'bytes end_entity_der = 2;\n  bytes extra = 3;'),
    schema.replace('// Rust port: containers/provider.rs#VerificationKey\n',''),
  ]) {
    assert.notEqual(changed,schema);
    assert.throws(()=>nativeProjections(changed),/verification port|projection field/u);
  }
});
test("native DTO shapes derive from every canonical field, including real presence",()=>{
  const projections=nativeProjections(schema);
  assert.equal(projections.length,18);
  assert.match(projections.find((value)=>value.name==="VerifiedDetachedCoseMac0").source,/Option<zeroize::Zeroizing<Vec<u8>>>/u);
  const changed=nativeProjections(schema.replace("optional bytes protected_kid = 3;","bytes protected_kid = 3;"));
  assert.doesNotMatch(changed.find((value)=>value.name==="VerifiedDetachedCoseMac0").source,/Option</u);
  assert.throws(()=>nativeProjections(schema.replace("message CoseMac0VerifyResult {","message CoseMac0VerifyResult {\n bytes another_value = 20;")),/uncovered projection field/u);
  assert.throws(()=>nativeProjections(schema.replace('"source":"protected_headers","visibility":"internal"','"source":"missing_field","visibility":"internal"')),/missing projection field/u);
  assert.throws(()=>nativeProjections(schema.replace('"source":"protected_headers","visibility":"internal"','"source":"algorithm","visibility":"internal"')),/duplicate projection field/u);
  assert.throws(()=>nativeProjections(schema.replace('"source":"key.context_id","visibility":"internal","width":32','"source":"key.context_id","visibility":"internal","width":33')),/fixed width/u);
  const source="crates/cose/src/mac0/types.rs";
  assert.throws(()=>check(new Map([[source,readFileSync(source,"utf8")+"\npub struct VerifiedDetachedCoseMac0 { another_value: u8 }\n"]])),/must be generated/u);
});
test("all native enum destinations come from typed Buffa options",()=>{
  const bindings=nativeAdapterBindings(schema);
  assert.equal(bindings.filter(value=>value.kind==="selectors").length,17);
  assert.equal(bindings.filter(value=>value.kind==="payloads").length,2);
  assert.equal(bindings.filter(value=>value.kind==="borrowed").length,5);
  assert.throws(()=>nativeAdapterBindings(schema.replace('file: "cose_signature_algorithm.rs"','file: "../escape.rs"')),/incomplete native adapter/u);
  assert.throws(()=>nativeAdapterBindings(schema.replace('name: "SigningInput"','name: "MissingInput"')),/schema binding/u);
});
test("an annotation cannot authorize a second owned request or policy model",()=>{
  const source="crates/cose/src/policy/validate.rs";
  assert.throws(()=>check(new Map([[source,readFileSync(source,"utf8").replace("contract: ContractPolicy,","contract: ContractPolicy,\n    allow_any: bool,")]])),/only its Buffa contract/u);
  const another="crates/cose/src/another_request.rs";
  assert.throws(()=>check(new Map([[path,schema+"\n// Rust view: another_request.rs#AnotherRequest\n"],[another,"pub struct AnotherRequest { pub input: Vec<u8> }\n"]])),/must derive from protobuf fields/u);
  const owner="crates/cose/src/containers/agreement_key.rs";
  assert.throws(()=>check(new Map([[owner,readFileSync(owner,"utf8").replace("pub struct AgreementKey {","pub struct AgreementKey {\n    pub bypass: u32,")]])),/parallel DTO fields/u);
});
test("native cleanup requires every schema field and destruction owner",()=>{
  const generatedPath="crates/proto/src/generated/buffa/reallyme.cose.v1.cose.rs";
  const generated=readFileSync(generatedPath,"utf8");
  const validate=(changed)=>assertGuardedBuffaContract({root:process.cwd(),readText:(name)=>name===generatedPath?changed:readFileSync(name,"utf8"),fail:(message)=>assert.fail(message),assertWorkflowRunStep:()=>{}},false);
  assert.doesNotThrow(()=>validate(generated));
  assert.equal(schemaScalarClassifications(schema).find((value)=>value.message==="CoseSign1CreateRequest" && value.field==="kid")?.sensitivity,"sensitive");
  for(const changed of [
    generated.replace("pub private_key: crate::SecretBytes,","pub private_key: Vec<u8>,"),
    generated.replace("impl ::buffa::sensitive::ZeroizeOnDrop for CoseSign1CreateRequest", "impl Removed for CoseSign1CreateRequest"),
    generated.replace("impl ::core::ops::Drop for CoseSign1CreateRequest", "impl Removed for CoseSign1CreateRequest"),
  ]) {
    assert.notEqual(changed,generated);
    assert.throws(()=>validate(changed),/wipe owner|native Drop|cleanup family/u);
  }
});
test("a local enum projection cannot replace Buffa adapter output",()=>{
  const adapter="crates/cose/src/generated_contract/cose_signature_algorithm.rs";
  const source=readFileSync(adapter,"utf8");
  assert.throws(()=>assertGuardedBuffaContract({
    root:process.cwd(),
    readText:(name)=>name===adapter?source.replace("// @generated by reallyme-buffa-codegen 0.1.5.","// Local projection."):readFileSync(name,"utf8"),
    fail:(message)=>assert.fail(message),assertWorkflowRunStep:()=>{},
  },false),/native enums must be generated by pinned Buffa/u);
});
test("schema ownership scopes empty messages and ignores comment braces",()=>{
  const source=`message Empty {}
message Actual {
 // This brace } is not a scope boundary.
 oneof value {
  // SENSITIVE: exact bytes.
  bytes standalone = 1;
 }
}
`;
  assert.equal(schemaMessageBodies(source).get("Empty"),"");
  assert.equal(schemaScalarClassifications(source).length,1);
  assert.deepEqual(schemaScalarClassifications(source)[0],{message:"Actual",field:"standalone",kind:"bytes",sensitivity:"sensitive"});
  assert.throws(()=>schemaMessageBodies("message Broken {"),/unterminated/u);
});
test("oneof scalar ownership follows the generated type path for digit-bearing names",()=>{
  const generatedPath="crates/proto/src/generated/buffa/reallyme.cose.v1.cose.rs";
  const oneofPath="crates/proto/src/generated/buffa/reallyme.cose.v1.cose.__oneof.rs";
  const generated=readFileSync(generatedPath,"utf8");
  const oneofs=readFileSync(oneofPath,"utf8");
  const validate=(changes)=>assertGuardedBuffaContract({root:process.cwd(),readText:(name)=>changes.get(name)??readFileSync(name,"utf8"),fail:(message)=>assert.fail(message),assertWorkflowRunStep:()=>{}},false);
  validate(new Map());
  const marker="pub mod cose_counter_signature0verify_request {";
  const start=oneofs.indexOf(marker);
  assert.notEqual(start,-1);
  const unguarded=oneofs.slice(0,start)+oneofs.slice(start).replace("Standalone(crate::SecretBytes)","Standalone(::std::vec::Vec<u8>)");
  assert.notEqual(unguarded,oneofs);
  assert.throws(()=>validate(new Map([[oneofPath,unguarded]])),/native wipe owner/u);
  const missing=generated.replace("Option<__buffa::oneof::cose_counter_signature0verify_request::Signature>","Option<__buffa::oneof::missing_counter_owner::Signature>");
  assert.notEqual(missing,generated);
  assert.throws(()=>validate(new Map([[generatedPath,missing]])),/native wipe owner/u);
});
test("handwritten presence flags cannot return to the schema",()=>{
  assert.throws(()=>check(new Map([[path,schema.replace("message CoseMac0VerifyResult {", "message CoseMac0VerifyResult {\n bool has_another_value = 19;")]])),/scalar presence/u);
});
test("retired presence flag numbers and names remain reserved",()=>{
  for (const [message,number,name] of [
    ["CoseSign1CreateRequest",5,"has_kid"],
    ["CoseSign1CreateDetachedRequest",5,"has_kid"],
    ["CoseKeyFromPrivateBytesRequest",4,"has_public_key"],
    ["CoseMlKemEncryptRequest",8,"has_supp_priv_info"],
    ["CoseMlKemDecryptRequest",6,"has_supp_priv_info"],
    ["CoseMac0VerifyResult",4,"has_protected_kid"],
    ["CoseIsoSign1VerifyResult",4,"has_protected_kid"],
    ["CoseIsoSign1VerifyResult",6,"has_attached_payload"],
    ["CoseContainerVerifyResult",11,"has_certificate_sha256"],
    ["CoseSign1VerifyResult",5,"has_exact_signature_algorithm"],
    ["CoseKeyBytesResult",3,"has_signature_algorithm"],
  ]) {
    const body=new RegExp(`message ${message} \\{([\\s\\S]*?)\\n\\}`,"u").exec(schema)?.[1];
    assert.equal(typeof body,"string");
    assert.ok(body.includes(`reserved ${number};`));
    assert.ok(body.includes(`reserved "${name}";`));
  }
});
test("adding an associated public operation requires an explicit schema binding",()=>{
  const source="crates/cose/src/policy/validate.rs";
  assert.throws(()=>check(new Map([[source,readFileSync(source,"utf8")+"\nimpl CosePolicy { pub fn unrelated_operation(&self) {} }\n"]])),/needs a protobuf contract/u);
});
test("value projections cannot reference a missing schema type or method",()=>{
  assert.throws(()=>check(new Map([[path,schema.replace("=> CoseVerificationPolicy: new", "=> MissingPolicy: new")]])),/missing protobuf type/u);
  assert.throws(()=>check(new Map([[path,schema.replace("=> CoseVerificationPolicy: new", "=> CoseVerificationPolicy: missing, new")]])),/stale protobuf value method/u);
});
test("an operation route does not authorize a handwritten public selector",()=>{
  assert.throws(()=>check(new Map([["crates/cose/src/another_selector.rs","pub enum AnotherSelector { One, Two }\n"]])),/must be generated/u);
});
test("a public error cannot grow another handwritten reason enum",()=>{
  assert.throws(()=>check(new Map([["crates/cose/src/another_error.rs","pub enum AnotherErrorReason { Failed }\n"]])),/must be generated/u);
});
test("aliases and nested public types cannot hide a parallel contract",()=>{
  assert.throws(()=>check(new Map([["crates/cose/src/another_alias.rs","pub type UntypedError = String;\n"]])),/canonical contract type/u);
  assert.throws(()=>check(new Map([["crates/cose/src/another_owner.rs","pub mod nested {\n    pub struct AnotherOwner { value: u64 }\n}\n"]])),/authoritative protobuf view/u);
});
test("a borrowed-view annotation cannot authorize an owned selector",()=>{
  const changed=schema.replace("message CoseProviderRegistry {","// Rust borrowed view: another_selector.rs#AnotherSelector\nmessage CoseProviderRegistry {");
  assert.throws(()=>check(new Map([[path,changed],["crates/cose/src/another_selector.rs","pub enum AnotherSelector { One }\n"]])),/must be generated/u);
});
test("every provider method requires its generated callback field",()=>{
  const source="crates/cose/src/operation_contract/providers.rs";
  assert.throws(()=>check(new Map([[source,readFileSync(source,"utf8").replace("pub trait OperationProviders {","pub trait OperationProviders {\n fn hidden_callback(&self);\n")]])),/needs a protobuf callback/u);
});
test("provider callback targets must exist in the schema",()=>{
  assert.throws(()=>check(new Map([[path,schema.replace("=> CoseProviderCallRequest.sign","=> CoseProviderCallRequest.missing")]])),/missing protobuf field/u);
});
test("provider reason identity cannot migrate into a primitive family band",()=>{
  assert.throws(()=>check(new Map([[path,schema.replace("COSE_ERROR_REASON_PROVIDER_UNAVAILABLE = 201;","COSE_ERROR_REASON_PROVIDER_UNAVAILABLE = 908;")]])),/numeric band disagree/u);
});
test("typ requires a generated oneof and constants require schema generation",()=>{
  assert.throws(()=>check(new Map([[path,schema.replace("oneof value {","oneof wrong {")]])),/protobuf oneof/u);
  assert.throws(()=>check(new Map([["crates/cose/src/another_constant.rs","pub const UNDECLARED_LIMIT: usize = 7;\n"]])),/must derive from protobuf/u);
});
test("native selectors and aliases derive from the one schema list",()=>{
  const errors=generateErrorAliases(schema);
  assert.match(errors.proto,/MalformedCbor: Self = Self::CommonCbor/u);
  assert.match(errors.native,/Cbor: Self = Self::from_reason\(CoseErrorReason::CommonCbor\)/u);
});
test("native Eq compatibility cannot hide a floating-point schema change",()=>{
  assert.throws(()=>equalityExtensions(schema.replace("uint64 content_format = 2;","double content_format = 2;")),/equality-safe/u);
});

test("receipt accessors borrow the projected owner and preserve authenticated presence",()=>{
  const records=nativeProjections(schema);
  const receipt=records.find(item=>item.name==="VerifiedContainer").source;
  assert.match(receipt,/fn verification_context\(&self\) -> &\[u8; 32\] \{ &self.context \}/u);
  assert.match(receipt,/fn selected_certificate_sha256\(&self\) -> Option<&\[u8; 32\]> \{ self.certificate_digest.as_deref\(\) \}/u);
  assert.match(receipt,/fn unprotected_headers\(&self\) -> &\[u8\] \{ &self.unprotected \}/u);
  const unknown = schema.replace('"accessor":{"name":"verification_context"', '"unused":{"name":"verification_context"');
  assert.notEqual(unknown,schema);
  assert.throws(()=>nativeProjections(unknown), /invalid RustProjection record/u);
  for(const changed of [
    schema.replace('"accessor":{"name":"verification_context"', '"accessor":{"name":"policy"'),
    schema.replace('"accessor":{"name":"verification_context"', '"accessor":{"name":"invalid-name"'),
    schema.replace('"visibility":"internal","accessor":', '"visibility":"public","accessor":'),
  ]) {
    assert.notEqual(changed,schema);
    assert.throws(()=>nativeProjections(changed), /projection accessor/u);
  }
});

test("borrowed ML-KEM construction derives every input and optional replacement from the projection", () => {
  for (const mode of ["Encrypt", "Decrypt"]) {
    const record = nativeProjections(schema).find(entry => entry.name === "CoseMlKem" + mode + "Request");
    assert.deepEqual(record.generatedMethods, ["new", "with_supp_priv_info"]);
    assert.match(record.source, /pub const fn with_supp_priv_info\(mut self, supp_priv_info: Option<&'a \[u8\]>/u);
    assert.match(record.source, /self\.supp_priv_info = supp_priv_info;/u);
    assert.doesNotMatch(record.source, /to_vec|clone\(/u);
  }
  assert.throws(() => nativeProjections(schema.replace("new, with_supp_priv_info", "new, with_plaintext")), /optional bytes/u);
});

test("policy-only Buffa validation rejects tampered projection inventory digests", () => {
  const target = "packages/swift/Sources/Sign1Contract.swift";
  const altered = readFileSync(target, "utf8") + "\n// tampered\n";
  assert.throws(() => assertGuardedBuffaContract({
    root: process.cwd(),
    readText: (name) => name === target ? altered : readFileSync(name, "utf8"),
    fail: (message) => assert.fail(message),
    assertWorkflowRunStep: () => {},
  }, false), /projection inventory digest mismatch/u);
});

test("policy-only Buffa validation rejects omitted inputs, omitted outputs and duplicate entries", () => {
  const name = "gen/projections/cose.json";
  for (const field of ["inputs", "outputs"]) {
    for (const duplicate of [false, true]) {
      const inventory = JSON.parse(readFileSync(name, "utf8"));
      const entries = inventory[field];
      if (duplicate) entries.push(entries[0]);
      else entries.splice(0, 1);
      const altered = JSON.stringify(inventory, null, 2) + "\n";
      assert.throws(() => assertGuardedBuffaContract({
        root: process.cwd(),
        readText: path => path === name ? altered : readFileSync(path, "utf8"),
        fail: message => assert.fail(message),
        assertWorkflowRunStep: () => {},
      }, false), /incomplete file set/u);
    }
  }
});

test("type contract enforces signature/callback includes and where-clause impl methods", () => {
  const sigModule = "crates/cose/src/policy/validate.rs";
  assert.throws(
    () => check(new Map([[sigModule, readFileSync(sigModule, "utf8").replace('include!("../generated_contract/check_policy_validate.rs");', "")]])),
    /missing generated signature check/u,
  );
  const cbModule = "crates/cose/src/mac0/key.rs";
  assert.throws(
    () => check(new Map([[cbModule, readFileSync(cbModule, "utf8").replace('include!("../generated_contract/callback_cose_mac_verifier.rs");', "")]])),
    /missing generated callback check/u,
  );
  assert.throws(
    () => check(new Map([[sigModule, readFileSync(sigModule, "utf8") + "\nimpl<T> CosePolicy where T: Clone { pub fn hidden_where_method(&self) {} }\n"]])),
    /needs a protobuf contract/u,
  );
});
