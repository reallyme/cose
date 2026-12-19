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

export function sign1Models(document, abiVersion) {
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
  return new Map([[sdkPaths[0], swift.join("\n")], [sdkPaths[1], kotlin.join("\n")]]);
}
