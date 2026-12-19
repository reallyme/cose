// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const errorPaths = [
  "packages/swift/Sources/CoseErrorReason.swift",
  "packages/kotlin/src/main/kotlin/me/really/cose/CoseErrorReason.kt",
];

const supported = ["ES256", "ML_DSA_44", "ML_DSA_65", "ML_DSA_87"];

function enumValues(file, type, prefix) {
  const definitions = file.enumType.filter(item => item.name === type);
  if (definitions.length !== 1 || definitions[0].value[0]?.name !== prefix + "UNSPECIFIED" ||
      definitions[0].value[0].number !== 0 || definitions[0].value.length < 2) {
    throw new TypeError("Missing or invalid SDK enum " + type);
  }
  const numbers = new Set();
  const values = new Map();
  for (const {name, number, options} of definitions[0].value) {
    const key = name.slice(prefix.length);
    if (!name.startsWith(prefix) || !/^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/u.test(key) ||
        !Number.isInteger(number) || number < 0 || number > 0x7fff_ffff ||
        numbers.has(number) || values.has(key)) {
      throw new TypeError("Invalid or ambiguous SDK selector in " + type);
    }
    numbers.add(number);
    values.set(key, {name: key, number, deprecated: options?.deprecated === true});
  }
  return values;
}

export function mobileErrors(document) {
  const files = document.file.filter(file => file.package === "reallyme.cose.v1" &&
    file.name === "reallyme/cose/v1/cose.proto");
  if (files.length !== 1) throw new TypeError("Missing canonical COSE descriptor");
  const reasons = enumValues(files[0], "CoseErrorReason", "COSE_ERROR_REASON_");
  const selectors = enumValues(files[0], "CoseSignatureAlgorithm", "COSE_SIGNATURE_ALGORITHM_");
  const algorithms = supported.map(name => {
    const value = selectors.get(name);
    if (!value || value.deprecated) throw new TypeError("Missing current mobile signing algorithm");
    return value;
  });
  return render([...reasons.values()], algorithms);
}

function render(entries, algorithms) {
  const license = "// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited\n// SPDX-License-Identifier: MIT OR Apache-2.0\n\n// Generated from CoseErrorReason in cose.proto.\n";
  const camelCase = (name) => name.toLowerCase().replace(/_([a-z0-9])/gu, (_, letter) => letter.toUpperCase());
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
  if (args.length === 0) {
    // Regenerate the entire projection set so the inventory stays consistent.
    execFileSync(process.execPath, ["scripts/generate_cose_contract.mjs"], { cwd: root, stdio: "inherit" });
  } else {
    // Policy-only CI has no Buf installation. Cross-check the published
    // selectors independently without permitting this path to write output.
    const source = readFileSync(new URL("crates/proto/proto/reallyme/cose/v1/cose.proto", root), "utf8");
    const body = /^enum CoseErrorReason \{\n([\s\S]*?)^\}/mu.exec(source)?.[1];
    if (!body) throw new TypeError("Missing CoseErrorReason schema");
    const reasons = [...body.matchAll(/^  COSE_ERROR_REASON_([A-Z0-9_]+) = ([0-9]+)(?:\s*\[[^\]]*\])?;$/gmu)]
      .map(([, name, number]) => ({ name, number }));
    if (!reasons.length || reasons.length !== body.match(/^\s*COSE_ERROR_REASON_/gmu)?.length) {
      throw new TypeError("Incomplete CoseErrorReason schema");
    }
    const algorithms = supported.map(name => {
      const number = new RegExp(`^  COSE_SIGNATURE_ALGORITHM_${name} = ([0-9]+);$`, "mu").exec(source)?.[1];
      if (!number) throw new TypeError("Missing mobile signing algorithm");
      return { name, number };
    });
    for (const [path, generated] of render(reasons, algorithms)) {
      if (readFileSync(new URL(path, root), "utf8") !== generated) throw new TypeError("Stale mobile error bindings");
    }
  }
}
