// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Project only the fields used by the external signer. The protobuf
// descriptor owns their names, presence, cardinality and scalar types.
function sdkFields(document) {
  const namespace = "reallyme.cose.v1";
  const records = new Map(document.file
    .filter(file => file.package === namespace)
    .flatMap(file => file.messageType ?? [])
    .map(message => [message.name, message]));
  return (record, name, kind, repeated = false) => {
    const field = records.get(record)?.field?.find(candidate => candidate.name === name);
    const expected = kind.startsWith("Cose") ? "." + namespace + "." + kind : "TYPE_" + kind;
    if (!field || (field.typeName ?? field.type) !== expected || field.proto3Optional ||
        (field.label === "LABEL_REPEATED") !== repeated) {
      throw new TypeError("Unsupported SDK projection " + record + "." + name);
    }
    return {
      number: field.number,
      key: field.name.replace(/_([a-z])/gu, (_, token) => token.toUpperCase()),
      kind: field.typeName?.split(".").at(-1) ?? field.type.replace(/^TYPE_/u, ""),
      repeated: field.label === "LABEL_REPEATED",
      oneof: field.oneofIndex,
    };
  };
}

export const sdkPaths = [
  "packages/swift/Sources/Sign1Contract.swift",
  "packages/kotlin/src/main/kotlin/me/really/cose/Sign1Contract.kt",
  "packages/ts/src/wasm-contract.ts",
];

const header = "// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited\n" +
  "// SPDX-License-Identifier: MIT OR Apache-2.0\n\n// Generated from reallyme/cose/v1/cose.proto. Do not edit.\n";

// Only canonical selector cases can cross the inspection ABI. Deprecated
// wire spellings normalize in Rust and must never appear in native results.
function keyRegistrations(document, swift, kotlin) {
  const file = document.file.find(item => item.name === "reallyme/cose/v1/cose.proto");
  const variants = file?.options?.["[buffa.ext.file]"]?.adapters?.selectors
    ?.find(item => item.name === "CoseSignatureAlgorithm")?.variants;
  const values = file?.enumType?.find(item => item.name === "CoseSignatureAlgorithm")?.value;
  if (!variants?.length || !values?.length) throw new TypeError("Missing key registrations");
  const ids = new Set();
  const names = new Set();
  const note = "Canonical protobuf registration of an inspected key. Signing support is a separate capability.";
  swift.push("/// " + note, "public enum CoseKeySignatureAlgorithm: Int32, Sendable {");
  kotlin.push("/** " + note + " */", "public enum class CoseKeySignatureAlgorithm(public val number: Int) {");
  for (const {name, source} of variants) {
    const value = values.find(item => item.name === source);
    if (!value || value.options?.deprecated || !Number.isInteger(value.number) || value.number < 1 ||
        value.number > 0x7fff_ffff || ids.has(value.number) || names.has(name) ||
        !/^[A-Z][a-zA-Z0-9]*$/u.test(name) || !/^COSE_SIGNATURE_ALGORITHM_[A-Z0-9_]+$/u.test(source)) {
      throw new TypeError("Invalid canonical key registration");
    }
    names.add(name);
    ids.add(value.number);
    swift.push("    case " + name[0].toLowerCase() + name.slice(1) + " = " + value.number);
    kotlin.push("    " + source.slice("COSE_SIGNATURE_ALGORITHM_".length) + "(" + value.number + "),");
  }
  swift.push("}", "");
  kotlin.push("}", "");
}

export function sign1Models(document, abiVersion, schema) {
  if (!/^[1-9]\d*$/u.test(abiVersion)) throw new TypeError("Missing mobile ABI version");
  const fields = sdkFields(document);
  const swift = [header, "import Foundation", "", "let coseNativeABIVersion: Int32 = " + abiVersion, "", "/// An RFC 9596 protected typ value.", "public enum CoseSign1Type: Equatable, Sendable {"];
  const kotlin = [header, "package me.really.cose", "", "internal const val COSE_NATIVE_ABI_VERSION: Int = " + abiVersion, "", "/** An RFC 9596 protected typ value. */", "public sealed interface CoseSign1Type {"];
  const variants = [fields("CoseType", "media_type", "STRING"), fields("CoseType", "content_format", "UINT64")];
  if (variants[0].oneof === undefined || variants[0].oneof !== variants[1].oneof) {
    throw new TypeError("CoseType must preserve oneof presence");
  }
  for (const {key, kind} of variants) {
    const title = key[0].toUpperCase() + key.slice(1);
    swift.push("    case " + key + "(" + (kind === "STRING" ? "String" : "UInt64") + ")");
    kotlin.push("    public data class " + title + "(public val value: " + (kind === "STRING" ? "String" : "ULong") + ") : CoseSign1Type", "");
  }
  swift.push("}", "");
  kotlin.pop();
  kotlin.push("}", "");

  // The SDK's protected-chain profile fixes placement, enforces native limits
  // and treats an absent attached payload differently from an empty payload.
  function property(field, alias, optional = false) {
    const chain = field.kind === "CoseX5Chain";
    const source = chain ? fields(field.kind, "certificates_der", "BYTES", true) : field;
    const types = { BOOL: ["Bool", "Boolean"], BYTES: ["Data", "ByteArray"], CoseType: ["CoseSign1Type", "CoseSign1Type"] };
    const [sw, kt] = types[source.kind];
    return {
      name: alias ?? field.key,
      swift: (source.repeated ? "[" + sw + "]" : sw) + (optional ? "?" : ""),
      kotlin: (source.repeated ? "List<" + kt + ">" : kt) + (optional ? "?" : ""),
      swDefault: chain ? "[]" : optional ? "nil" : "false",
      ktDefault: chain ? "emptyList()" : optional ? "null" : "false",
    };
  }
  for (const options of [true, false]) {
    const name = options ? "CoseSign1Options" : "CoseVerifiedSign1";
    const members = options ? [
      property(fields("CoseSign1VerifyProfileRequest", "detached", "BOOL")),
      property(fields("CoseSign1Options", "tag", "BOOL"), "tagged"),
      property(fields("CoseSign1Options", "protected_type", "CoseType"), "type", true),
      property(fields("CoseSign1Options", "x5chain", "CoseX5Chain")),
    ] : [
      property(fields("CoseSign1VerifyResult", "payload", "BYTES"), undefined, true),
      property(fields("CoseSign1VerifyResult", "protected_type", "CoseType"), "type", true),
      property(fields("CoseSign1X5ChainResult", "x5chain", "CoseX5Chain")),
    ];
    const note = options ? "The protected certificate chain contains leaf-first DER."
      : "Detached payloads are absent. An attached empty payload remains present. Trust is caller-owned.";
    swift.push("/// " + note, "public struct " + name + ": Sendable {");
    kotlin.push("/** " + note + " */", "public class " + name + (options ? "" : " internal constructor") + "(");
    for (const f of members) {
      swift.push("    public let " + f.name + ": " + f.swift);
      kotlin.push("    public val " + f.name + ": " + f.kotlin + (options ? " = " + f.ktDefault : "") + ",");
    }
    if (options) {
      swift.push("", "    public init(",
        members.map(f => "        " + f.name + ": " + f.swift + " = " + f.swDefault).join(",\n"),
        "    ) {", ...members.map(f => "        self." + f.name + " = " + f.name), "    }");
    }
    swift.push("}", "");
    kotlin.push(")", "");
  }
  keyRegistrations(document, swift, kotlin);
  signerContracts(document, schema, fields, swift, kotlin);
  mobileFacade(fields, schema, swift, kotlin);
  return new Map([[sdkPaths[0], swift.join("\n")], [sdkPaths[1], kotlin.join("\n")],
    [sdkPaths[2], wasmContract(schema, fields)]]);

}

// A signer is only a message-signing capability. The enrolled public key,
// signature encoding and exact registration stay bound to the same profile.
function signerContracts(document, schema, fields, swift, kotlin) {
  const file = document.file.find(item => item.package === "reallyme.cose.v1");
  function selector(type, value) {
    const entry = file.enumType.find(item => item.name === type)?.value.find(item => item.name === value);
    if (!entry?.number || entry.options?.deprecated) throw new TypeError("Invalid signing selector " + value);
  }
  fields("CoseProviderSignerDescription", "key", "CoseWorkingKey");
  fields("CoseWorkingKey", "public_key", "BYTES");
  fields("CoseProviderSignerDescription", "signing_mode", "CoseSigningMode");
  fields("CoseProviderSignerDescription", "signature_encoding", "CoseSignatureEncoding");
  const call = fields("CoseProviderCallRequest", "sign", "CoseSigningInput");
  const input = fields("CoseSigningInput", "message", "CoseOpaqueBytes");
  const result = fields("CoseProviderCallResult", "sign", "CoseOpaqueBytes");
  fields("CoseOpaqueBytes", "encoded", "BYTES");
  if ([call, input, result].some(field => field.oneof === undefined) || call.number !== result.number) {
    throw new TypeError("Signer must be a paired message callback");
  }
  kotlin.push("public class CoseException(public val reason: CoseErrorReason) : java.security.GeneralSecurityException() {",
    "    public val reasonNumber: Int get() = reason.number", "}", "");
  const profiles = new Map([
    ["ES256", ["CoseES256Signer", "publicKeyX963", "ECDSA_DER", "Sign the full message with P-256 and SHA-256 and return ASN.1 DER."]],
    ["ML_DSA_44,ML_DSA_65,ML_DSA_87", ["CoseMLDSASigner", "publicKey", "COSE_NATIVE", "Sign the full message with pure ML-DSA and an empty context and return the raw signature."]],
  ]);
  for (const line of schema.split("\n").filter(line => line.startsWith("// Mobile signer:"))) {
    const row = /^\/\/ Mobile signer: (\w+)\.(\w+) => ([A-Z0-9_,]+) MESSAGE (\w+)$/u.exec(line);
    if (!row) throw new TypeError("Invalid signer declaration");
    const [, name, key, algorithms, encoding] = row;
    const profile = profiles.get(algorithms);
    if (!profile || profile[0] !== name || profile[1] !== key || profile[2] !== encoding) throw new TypeError("Inconsistent signer profile");
    profiles.delete(algorithms);
    selector("CoseSigningMode", "COSE_SIGNING_MODE_MESSAGE");
    selector("CoseSignatureEncoding", "COSE_SIGNATURE_ENCODING_" + encoding);
    for (const id of algorithms.split(",")) selector("CoseSignatureAlgorithm", "COSE_SIGNATURE_ALGORITHM_" + id);
    swift.push("/// " + profile[3], "public protocol " + name + ": Sendable {",
      "    var " + key + ": Data { get }", "    func sign(message: Data) throws(CoseErrorReason) -> Data", "}", "");
    kotlin.push("/** " + profile[3] + " */", "public interface " + name + " {", "    public val " + key + ": ByteArray", "",
      "    /** The caller takes ownership of the returned signature and wipes it after use. */",
      "    @Throws(CoseException::class)", "    public fun sign(message: ByteArray): ByteArray", "}", "");
  }
  if (profiles.size) throw new TypeError("Incomplete signer profiles");
}

function wasmContract(schema, fields) {
  const lines = schema.split("\n").filter(line => line.startsWith("// WASM "));
  const expected = [
    "// WASM factory: createCose => CoseOperationRequest CoseOperationResponseV2",
    "// WASM bytes: executeProtobuf => executeOperation",
    "// WASM bytes: executeProtoJson => executeOperationJson",
    "// WASM signer: sign1WithCrypto => sign1_prepare_external sign1_finish_external",
  ];
  if (lines.length !== expected.length || expected.some(line => !lines.includes(line))) throw new TypeError("Incomplete WASM factory");
  const outcome = fields("CoseOperationResponseV2", "result", "CoseOperationResult");
  const failure = fields("CoseOperationResponseV2", "error", "CoseError");
  if (outcome.oneof === undefined || outcome.oneof !== failure.oneof) throw new TypeError("Invalid WASM outcome");
  for (const [branch, request, result] of [
    ["sign1_prepare_external", "CoseSign1PrepareExternalRequest", "CoseSign1SignatureStructureResult"],
    ["sign1_finish_external", "CoseSign1FinishExternalRequest", "CoseSign1CreateResult"],
  ]) {
    const input = fields("CoseOperationRequest", branch, request);
    const output = fields("CoseOperationResult", branch, result);
    if (input.oneof === undefined || output.oneof === undefined || input.number !== output.number) throw new TypeError("Unpaired WASM operation");
  }
  fields("CoseSign1PrepareExternalRequest", "algorithm", "CoseSignatureAlgorithm");
  fields("CoseSign1SignatureStructureResult", "signature_structure", "BYTES");
  fields("CoseSign1FinishExternalRequest", "prepared", "CoseSign1PrepareExternalRequest");
  fields("CoseSign1CreateResult", "cose_sign1", "BYTES");
  fields("CoseSign1FinishExternalRequest", "public_key", "BYTES");
  fields("CoseSign1FinishExternalRequest", "signature", "BYTES");
  const operations = expected.slice(1, 3).map(line => {
    const [method, symbol] = line.slice("// WASM bytes: ".length).split(" => ");
    const abi = schema.split("\n").filter(entry => entry.startsWith("// ABI wasm: #[wasm_bindgen(js_name = " + symbol + ")] "));
    if (abi.length !== 1 || !abi[0].endsWith("(input: &Uint8Array) -> Uint8Array")) throw new TypeError("Invalid WASM byte operation");
    return "  " + method + "(request: Uint8Array): Uint8Array;";
  });
  return header + `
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
${operations.join("\n")}
}>;

export type CoseWasmSource = BufferSource | URL | Request | Response | WebAssembly.Module;
export type CoseFactory = (source?: CoseWasmSource) => Promise<Cose>;
export type Sign1WithCrypto = (
  cose: Cose,
  request: Readonly<CoseSign1PrepareExternalRequest>,
  publicKey: Uint8Array,
  secretKey: Uint8Array,
) => Uint8Array;
`;
}

// The two SDKs expose the same operations with different argument labels and
// default ordering. Select the key, registration and low-S policy together.
function mobileFacade(fields, schema, swift, kotlin) {
  for (const [record, names] of [
    ["CoseSign1PrepareExternalRequest", ["payload", "kid", "external_aad"]],
    ["CoseSign1VerifyRequest", ["cose_sign1", "public_key", "expected_kid", "external_aad"]],
    ["CoseSign1VerifyProfileRequest", ["detached_payload"]],
  ]) {
    for (const name of names) fields(record, name, "BYTES");
  }
  fields("CoseSign1PrepareExternalRequest", "options", "CoseSign1Options");
  fields("CoseSign1VerifyProfileRequest", "request", "CoseSign1VerifyRequest");
  const input = fields("CoseOperationRequest", "sign1_verify_external", "CoseSign1VerifyProfileRequest");
  const output = fields("CoseOperationResult", "sign1_verify_external", "CoseSign1X5ChainResult");
  if (input.oneof === undefined || output.oneof === undefined || input.number !== output.number) {
    throw new TypeError("Unpaired mobile verification");
  }
  for (const symbol of ["sign1_create", "sign1_verify", "derive_kid", "sign1_protobuf", "public_key_registration"]) {
    if (!schema.includes('// ABI c_abi: pub unsafe extern "C" fn rm_cose_' + symbol + "(")) {
      throw new TypeError("Missing mobile ABI " + symbol);
    }
  }
  swift.push("public enum CoseSign1 {");
  kotlin.push("public object CoseSign1 {");
  function method(name, note, sw, kt, result = null, overloads = true) {
    if (swift.at(-1) === "    }") swift.push("");
    swift.push("    /// " + note, "    public static func " + name + "(",
      ...sw[0].map(line => "        " + line),
      "    ) throws(CoseErrorReason) -> " + (result ?? "Data") + " {",
      ...sw[1].map(line => "        " + line), "    }");
    kotlin.push("    /** " + note + " */");
    if (overloads) kotlin.push("    @JvmOverloads");
    kotlin.push("    @Throws(CoseException::class)");
    const start = "    public fun " + name.replace(/ID$/u, "Id") + "(";
    const end = "): " + (result ?? "ByteArray") + " =";
    let signature = start + kt[0].join(", ") + end;
    if (signature.length > 120) {
      kotlin.push(start, ...kt[0].map(field => "        " + field + ","));
      signature = "    " + end;
    }
    const [call, ...rest] = kt[1];
    if (!rest.length && signature.length + 1 + call.length <= 120) {
      kotlin.push(signature + " " + call);
    } else {
      kotlin.push(signature, ...kt[1].map(line => "        " + line));
    }
    kotlin.push("");
  }
  function nativeCall(name, args) {
    return ["Sign1Operations", "    ." + name + "(", ...args.map(arg => "        " + arg + ","), "    )"];
  }
  const aad = "externalAad: ByteArray = ByteArray(0)";
  const suite = "algorithm: CoseSign1Algorithm = CoseSign1Algorithm.ES256";
  const options = "options: CoseSign1Options = CoseSign1Options()";
  const header = "payload: Data, externalAAD: Data = Data(), publicKey: Data, keyID: Data";
  const defaults = "algorithm: CoseSign1Algorithm = .es256, " + options;
  const key = "publicKey: ByteArray";
  const payload = ["payload: ByteArray", "keyId: ByteArray"];
  const verify = ["encoded: ByteArray", key, "expectedKeyId: ByteArray"];
  const untagged = "requireUntagged: Boolean = true";
  const low = "requireLowS: Boolean = true";
  for (const ml of [false, true]) {
    const suffix = ml ? "MLDSA" : "";
    const signer = ml ? "CoseMLDSASigner" : "CoseES256Signer";
    const point = ml ? "publicKey" : "publicKeyX963";
    const algorithm = ml ? "algorithm.mobileAlgorithm" : "CoseSign1Algorithm.es256";
    const selector = ml ? "algorithm.mobileAlgorithm" : "CoseSign1Algorithm.ES256";
    const explicit = ml ? ["algorithm: CoseMLDSAAlgorithm"] : [];
    const label = ml ? "ML-DSA" : "ES256";
    const signArgs = "payload: Data, externalAAD: Data = Data(), keyID: Data, " + (ml ? explicit[0] + "," : "");
    const ktArgs = [...payload, ...explicit, "signer: " + signer];
    for (const profile of [false, true]) {
      const flag = profile ? "options: CoseSign1Options" : "tagged: Bool = false";
      method("sign" + suffix, "Sign " + (profile ? "attached or detached" : "attached") + " content with the enrolled " + label + " key.",
        [[signArgs.trimEnd(), flag + ", using signer: any " + signer],
          profile ? [
            "let prepared = try prepare(",
            "    payload: payload, externalAAD: externalAAD, publicKey: signer." + point + ",",
            "    keyID: keyID, algorithm: " + algorithm + ", options: options)",
            "return try prepared.complete(signer.sign)",
          ] : ["try create(" + algorithm + ", payload, externalAAD, signer." + point + ", keyID, tagged, signer.sign)"]],
        [profile ? [...ktArgs, flag, aad] : [...ktArgs, aad, "tagged: Boolean = false"],
          profile ? ["prepare(payload, keyId, signer." + point + ", " + selector + ", externalAad, options)",
            "    .use { prepared -> Sign1Operations.complete(prepared, signer::sign) }"] :
            nativeCall("create", [selector, "payload", "keyId", "signer." + point, "externalAad", "tagged", "signer::sign"])],
        null, profile || !ml);
    }
    const policy = ml ? "false" : "requireLowS";
    method("verify" + suffix, "Authenticate attached " + label + " content against the trusted key and expected key ID.",
      [["_ encoded: Data, externalAAD: Data = Data(), " + point + ": Data, expectedKeyID: Data,",
        (ml ? explicit[0] + ", " : "") + "requireUntagged: Bool = true" + (ml ? "" : ", requireLowS: Bool = true")],
        ["try verify(", "    " + algorithm + ", encoded, externalAAD, " + point + ", expectedKeyID,",
          "    requireUntagged, " + policy + ")"]],
      [["encoded: ByteArray", point + ": ByteArray", "expectedKeyId: ByteArray", ...explicit, aad, untagged, ...(ml ? [] : [low])],
        nativeCall("verify", [selector, "encoded", point, "expectedKeyId", "externalAad", "requireUntagged", policy])],
      null, !ml);
    method("derive" + suffix + "KeyID", "Derive the SHA-256 identifier of the canonical " + label + " COSE_Key.",
      [[[point + ": Data", ...explicit].join(", ")], ["try deriveKeyID(algorithm: " + algorithm + ", publicKey: " + point + ")"]],
      [[...explicit, point + ": ByteArray"], ["deriveKeyId(" + selector + ", " + point + ")"]], null, false);
  }
  method("deriveKeyID", "Derive the canonical key identifier for an exact registration.",
    [["algorithm: CoseSign1Algorithm, publicKey: Data"], ["try deriveKeyID(algorithm, publicKey)"]],
    [["algorithm: CoseSign1Algorithm", key], ["Sign1Operations.deriveKeyId(algorithm, publicKey)"]], null, false);
  method("prepare", "Prepare an owned snapshot for external signing.",
    [[header + ",", defaults], ["try prepareSign1(payload, externalAAD, publicKey, keyID, algorithm, options)"]],
    [[...payload, key, suite, aad, options], ["prepareSign1(payload, keyId, publicKey, algorithm, externalAad, options)"]],
    "CosePreparedSign1");
  method("signWithCrypto", "Sign with a P-256 private scalar or a pure ML-DSA seed. Assembly verifies the enrolled public key.",
    [[header + ", secretKey: Data,", defaults], ["try signUsingCrypto(payload, externalAAD, publicKey, keyID, secretKey, algorithm, options)"]],
    [[...payload, key, "secretKey: ByteArray", suite, aad, options],
      ["Sign1Operations.signWithCrypto(payload, keyId, publicKey, secretKey, algorithm, externalAad, options)"]]);
  method("verifyWithMetadata", "Authenticate attached or detached content and return the protected metadata.",
    [["_ encoded: Data, detachedPayload: Data? = nil, externalAAD: Data = Data(), publicKey: Data, expectedKeyID: Data,",
      "algorithm: CoseSign1Algorithm = .es256, expectedType: CoseSign1Type? = nil,",
      "requireUntagged: Bool = true, requireLowS: Bool = true"],
      ["try verifySign1(", "    encoded, detachedPayload, externalAAD, publicKey, expectedKeyID, algorithm, expectedType,",
        "    requireUntagged, requireLowS)"]],
    [[...verify, suite, "detachedPayload: ByteArray? = null", aad, "expectedType: CoseSign1Type? = null", untagged, low],
      ["verifySign1(", ...["encoded", "publicKey", "expectedKeyId", "algorithm", "detachedPayload", "externalAad", "expectedType",
        "requireUntagged", "requireLowS"].map(name => "    " + name + ","), ")"]], "CoseVerifiedSign1");
  swift.push("}", "");
  kotlin.pop();
  kotlin.push("}", "");
}
