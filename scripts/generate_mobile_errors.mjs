// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const errorPaths = [
  "packages/swift/Sources/CoseErrorReason.swift",
  "packages/kotlin/src/main/kotlin/me/really/cose/CoseErrorReason.kt",
];

export function mobileErrors(source) {
  const body = /^enum CoseErrorReason \{\n([\s\S]*?)^\}/mu.exec(source)?.[1];
  if (body === undefined) throw new TypeError("Missing CoseErrorReason schema");
  const entries = [...body.matchAll(/^  COSE_ERROR_REASON_([A-Z0-9_]+) = ([0-9]+);$/gmu)]
    .map(([, name, number]) => ({ name, number }));
  if (entries.length !== body.split("\n").filter((line) => line.trimStart().startsWith("COSE_ERROR_REASON_")).length ||
      entries.length === 0) {
    throw new TypeError("Incomplete CoseErrorReason schema");
  }

  const license = "// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited\n// SPDX-License-Identifier: MIT OR Apache-2.0\n\n// Generated from CoseErrorReason in cose.proto.\n";
  const camelCase = (name) => name.toLowerCase().replace(/_([a-z0-9])/gu, (_, letter) => letter.toUpperCase());
  const algorithms = ["ES256", "ML_DSA_44", "ML_DSA_65", "ML_DSA_87"].map((name) => {
    const number = new RegExp(`^  COSE_SIGNATURE_ALGORITHM_${name} = ([0-9]+);$`, "mu").exec(source)?.[1];
    if (number === undefined) throw new TypeError("Missing mobile signing algorithm");
    return { name, number };
  });
  const mlDsa = algorithms.filter(({ name }) => name.startsWith("ML_DSA_"));
  const swift = `${license}
/// A stable protobuf reason code. Unknown code values survive transport.
public struct CoseErrorReason: RawRepresentable, Error, Equatable, Sendable {
    public let rawValue: Int32

    public init(rawValue: Int32) { self.rawValue = rawValue }

${entries.map(({ name, number }) => `    public static let ${camelCase(name)} = Self(rawValue: ${number})`).join("\n")}
}

/// Exact COSE registrations supported by the mobile Sign1 facade.
public enum CoseSign1Algorithm: Int32, Sendable {
${algorithms.map(({ name, number }) => `    case ${camelCase(name)} = ${number}`).join("\n")}
}

/// Pure ML-DSA registrations accepted by the external signer.
public enum CoseMLDSAAlgorithm: Int32, Sendable {
${mlDsa.map(({ name, number }) => `    case ${camelCase(name)} = ${number}`).join("\n")}

    var mobileAlgorithm: CoseSign1Algorithm {
        switch self {
${mlDsa.map(({ name }) => `        case .${camelCase(name)}: .${camelCase(name)}`).join("\n")}
        }
    }
}
`;
  const kotlin = `${license}
package me.really.cose

/** A stable protobuf reason code. Unknown code values survive transport. */
@JvmInline
public value class CoseErrorReason(public val number: Int) {
    public companion object {
${entries.map(({ name, number }) => `        public val ${name}: CoseErrorReason = CoseErrorReason(${number})`).join("\n")}
    }
}

/** Exact COSE registrations supported by the mobile Sign1 facade. */
public enum class CoseSign1Algorithm(internal val selector: Int) {
${algorithms.map(({ name, number }) => `    ${name}(${number}),`).join("\n")}
}

/** Pure ML-DSA registrations accepted by the external signer. */
public enum class CoseMLDSAAlgorithm(internal val mobileAlgorithm: CoseSign1Algorithm) {
${mlDsa.map(({ name }) => `    ${name}(CoseSign1Algorithm.${name}),`).join("\n")}
    ;

    internal val selector: Int get() = mobileAlgorithm.selector
}
`;

  return new Map([[errorPaths[0], swift], [errorPaths[1], kotlin]]);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  if (args.length > 1 || (args.length === 1 && args[0] !== "--check")) {
    throw new TypeError("Expected no arguments or --check");
  }
  const root = new URL("../", import.meta.url);
  const source = readFileSync(new URL("crates/proto/proto/reallyme/cose/v1/cose.proto", root), "utf8");
  for (const [path, generated] of mobileErrors(source)) {
    const destination = new URL(path, root);
    if (args.length === 0) writeFileSync(destination, generated);
    else if (readFileSync(destination, "utf8") !== generated) throw new TypeError("Stale mobile error bindings");
  }
}
