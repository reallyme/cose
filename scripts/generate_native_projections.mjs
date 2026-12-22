// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import { createRequire } from "node:module";

// Derive access from the projected storage type. A byte owner can only
// yield a shared borrow, including when its authenticated field is optional.
function accessor(entry, field, type) {
  const { name, doc } = entry.accessor;
  if (entry.visibility !== "internal" || !/^[a-z][a-z0-9_]*$/u.test(name) ||
      typeof doc !== "string" || !doc.trim() || /[\r\n]/u.test(doc)) {
    throw new TypeError("invalid projection accessor");
  }
  const member = "self." + entry.name;
  const prefix = "    /// " + doc + "\n    #[must_use]\n    pub ";
  if (field.type === "bytes") {
    if (field.cardinality === "repeated") throw new TypeError("unsupported byte accessor");
    const slice = entry.width === undefined ? "&[u8]" : "&[u8; " + entry.width + "]";
    const optional = field.cardinality === "optional";
    const result = optional ? "Option<" + slice + ">" : slice;
    const borrow = entry.width === undefined ? ".as_ref().map(|bytes| bytes.as_slice())" : ".as_deref()";
    const body = optional ? member + borrow : "&" + member;
    return prefix + "fn " + name + "(&self) -> " + result + " { " + body + " }";
  }
  // Copy is checked by the compiler. An owned non-Copy type needs a
  // deliberate borrowing rule before it can become a public accessor.
  if (!/^super::[A-Z]\w*$/u.test(type)) throw new TypeError("unsupported selector accessor");
  return prefix + "const fn " + name + "(&self) -> " + type + " { " + member + " }";
}

// Buffa owns the portable messages. These declarations retain the existing
// borrowed signatures and protected receipt fields without a second field list
// in Rust. Every source field must be projected or explicitly supplied elsewhere.
export function nativeProjections(schema, decode = createRequire(import.meta.url)("./gen/publication.mjs").decodeRustProjection) {
  const messages = new Map([...schema.matchAll(/message (\w+) \{([\s\S]*?)\n\}/gu)].map(([, name, body]) => [name, new Map([...body.matchAll(/^\s*(?:(optional|repeated) )?(\w+) (\w+) = \d+;/gmu)].map(([, cardinality, type, field]) => [field, {cardinality, type}]))]));
  const types = new Map([...schema.matchAll(/\/\/ Rust (?:closed enum|closed value|payload enum|byte limits): (\w+)\n(?:message|enum) (\w+) /gu)].map(([, native, wire]) => [wire, native]));
  const projections = [];
  for (const [, json] of schema.matchAll(/^\/\/ Rust projection: (.+)$/gmu)) {
    const projection = decode(json);
    if (!/^[a-z0-9_/]+\.rs#\w+$/u.test(projection.binding) || !messages.has(projection.message)) throw new TypeError("invalid native projection binding");
    const [path, name] = projection.binding.split("#");
    const used = new Set();
    const fieldAt = (source) => {
      let message = projection.message;
      const parts = source.split(".");
      for (const [index, part] of parts.entries()) {
        const field = messages.get(message)?.get(part);
        if (field === undefined) throw new TypeError(`missing projection field ${source}`);
        if (index === parts.length - 1) return field;
        if (field.cardinality !== undefined) throw new TypeError("cannot flatten a repeated or optional message");
        message = field.type;
      }
      throw new TypeError("empty projection field");
    };
    const claim = (source) => {
      fieldAt(source);
      if ([...used].some((value) => value === source || value.startsWith(`${source}.`) || source.startsWith(`${value}.`))) throw new TypeError("duplicate projection field");
      used.add(source);
    };
    const accessors = new Map();
    const parameters = new Map();
    const declarations = projection.fields.map((entry) => {
      if (!/^\w+$/u.test(entry.name) || !["public", "internal"].includes(entry.visibility)) throw new TypeError("invalid projection field declaration");
      const sources = entry.sources ?? [entry.source];
      sources.forEach(claim);
      const field = fieldAt(sources[0]);
      let type;
      if (entry.port !== undefined) {
        // A validated key remains a live provider capability. Never project
        // it as an owned copy of the untrusted wire description.
        if (!projection.borrowed || projection.copy || sources.length !== 1 || entry.view !== undefined ||
            entry.port !== "VerificationKey" || field.type !== "CoseWorkingKey" || field.cardinality !== undefined ||
            !schema.includes("// Rust port: containers/provider.rs#VerificationKey\n") ||
            messages.get("CoseProviderDescription")?.get("verification_key")?.type !== field.type) {
          throw new TypeError("invalid borrowed verification port");
        }
        type = "&'a dyn crate::containers::VerificationKey";
      } else if (entry.view !== undefined) {
        const view = projections.find((value) => value.name === entry.view);
        const borrowed = new RegExp(`// Rust borrowed view: [a-z0-9_/]+\\.rs#${entry.view}\\b`, "u").test(schema);
        // A compound projection can only reuse a schema-declared view. Verify
        // its complete source tuple, rather than accepting an arbitrary type.
        if (view !== undefined) {
          const expected = [...view.sources].sort();
          if (projection.message !== view.message || sources.toSorted().join() !== expected.join()) throw new TypeError("projection group differs from canonical fields");
          type = `super::${entry.view}`;
        } else if (borrowed) {
          if (!projection.borrowed) throw new TypeError("borrowed projection needs a lifetime");
          type = `crate::${entry.view === "Iso18013Sign1Content" ? "iso18013" : "containers"}::${entry.view}<'a>`;
        } else if (entry.view === "PeerKeyUsage" && field.type === "CosePeerKeyPurpose" && sources.length === 2 && fieldAt(sources[1]).type === "CoseSignatureSuite") {
          type = "super::PeerKeyUsage";
        } else throw new TypeError("unknown compound projection view");
      } else {
        if (sources.length !== 1) throw new TypeError("scalar projection needs one field");
        if (entry.representation === "crypto") {
          if (field.type !== "CoseSignatureAlgorithm" || field.cardinality !== undefined) throw new TypeError("invalid primitive compatibility projection");
          type = "reallyme_crypto::core::Algorithm";
        } else if (field.type === "CoseType") {
          type = "Option<crate::policy::typ::CoseType>";
        } else if (field.type === "bytes") {
          if (entry.width !== undefined && (!Number.isSafeInteger(entry.width) || entry.width < 1 || field.cardinality === "repeated")) throw new TypeError("invalid fixed projection width");
          if (entry.width !== undefined && !schema.includes(`// Rust fixed bytes: ${projection.message}.${entry.source} = ${entry.width}`)) throw new TypeError("fixed width must be declared by the schema");
          type = projection.borrowed ? "&'a [u8]" : `zeroize::Zeroizing<${entry.width === undefined ? "Vec<u8>" : `[u8; ${entry.width}]`}>`;
          if (field.cardinality === "repeated") type = projection.borrowed ? "&'a [Vec<u8>]" : "zeroize::Zeroizing<Vec<Vec<u8>>>";
          if (field.cardinality === "optional") type = `Option<${type}>`;
        } else {
          type = field.type === "bool" ? "bool" : types.has(field.type) ? `super::${types.get(field.type)}` : undefined;
          if (type === undefined) throw new TypeError(`unmapped projection type ${field.type}`);
          if (entry.representation === "optional") {
            if (!/enum \w+ /u.test(schema) || !new RegExp(`enum ${field.type} \\{`, "u").test(schema)) throw new TypeError("optional selector projection requires an enum");
            type = `Option<${type}>`;
          } else if (entry.representation !== undefined) throw new TypeError("unknown projection representation");
          if (field.cardinality === "repeated") {
            if (!projection.borrowed) throw new TypeError("owned repeated selector requires a generated message owner");
            type = `&'a [${type}]`;
          } else if (field.cardinality !== undefined) throw new TypeError("unsupported projection cardinality");
        }
      }
      parameters.set(entry.name, type);
      if (projection.accessors) {
        if (projection.borrowed || !entry.accessor || accessors.has(entry.accessor.name)) {
          throw new TypeError("missing or duplicate projection accessor");
        }
        accessors.set(entry.accessor.name, accessor(entry, field, type));
      } else if (entry.accessor) throw new TypeError("unexpected projection accessor");
      return `    /// Projection of ${projection.message}.${sources.join(", ")}.
    ${entry.visibility === "public" ? "pub" : "pub(crate)"} ${entry.name}: ${type},`;
    });
    for (const omission of projection.omit ?? []) {
      if (!omission.reason || !["argument", "proof", "detached", "group"].includes(omission.reason)) throw new TypeError("projection omission needs a contract reason");
      omission.fields.forEach(claim);
    }
    const covered = (message, prefix = "") => {
      for (const [name, field] of messages.get(message)) {
        const source = prefix + name;
        if (used.has(source)) continue;
        if ([...used].some((value) => value.startsWith(`${source}.`)) && messages.has(field.type)) covered(field.type, `${source}.`);
        else throw new TypeError(`uncovered projection field ${projection.message}.${source}`);
      }
    };
    covered(projection.message);
    if (new Set(projection.fields.map((entry) => entry.name)).size !== projection.fields.length) throw new TypeError("duplicate native projection name");
    if (projection.copy && projection.fields.some((entry) => fieldAt((entry.sources ?? [entry.source])[0]).type === "bytes")) throw new TypeError("byte owners cannot derive Copy or Debug");
    const module = name.replace(/([a-z0-9])([A-Z])/gu, "$1_$2").toLowerCase();
    const attributes = projection.copy ? "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n" : "";
    const methods = [];
    const prefix = "// Rust value methods: " + projection.binding + " => " + projection.message + ": ";
    const values = schema.split("\n").find(line => line.startsWith(prefix))?.slice(prefix.length).split(", ") ?? [];
    if (projection.borrowed && values.includes("new")) {
      if (!projection.non_exhaustive || projection.fields.some(entry => entry.visibility !== "internal")) {
        throw new TypeError("borrowed constructor requires closed fields");
      }
      const argumentsList = [...parameters].map(([field, type]) => field + ": " + type).join(", ");
      methods.push(`/// Borrow the complete request without copying key material.
pub const fn new(${argumentsList}) -> Self { Self { ${[...parameters.keys()].join(", ")} } }`);
      for (const method of values.filter(value => value !== "new")) {
        const field = /^with_(\w+)$/u.exec(method)?.[1];
        const type = parameters.get(field);
        if (type !== "Option<&'a [u8]>") throw new TypeError("borrowed replacement requires optional bytes");
        methods.push(`/// Replace the optional borrowed \`${field}\` bytes.
pub const fn ${method}(mut self, ${field}: ${type}) -> Self { self.${field} = ${field}; self }`);
      }
    }
    const source = `/// Native compatibility projection of the Buffa ${projection.message} contract.
${projection.non_exhaustive ? "#[must_use]\n#[non_exhaustive]\n" : ""}${attributes}pub struct ${name}${projection.borrowed ? "<'a>" : ""} {
${declarations.join("\n")}
}
${methods.length ? "\nimpl<'a> " + name + "<'a> {\n" + methods.join("\n") + "\n}\n" : ""}${accessors.size ? "\nimpl " + name + " {\n" + [...accessors.values()].join("\n") + "\n}\n" : ""}${!projection.borrowed && !projection.copy ? `\nimpl zeroize::ZeroizeOnDrop for ${name} {}\n` : ""}
`;
    projections.push({name, path, module, source, generatedMethods: methods.length ? values : [], message: projection.message, sources: projection.fields.flatMap((entry) => entry.sources ?? [entry.source])});
  }
  if (new Set(projections.map((value) => value.name)).size !== projections.length) throw new TypeError("duplicate native projection binding");
  return projections;
}

// Enum arms are borrowed views of canonical selector cases or oneof fields.
// Payloads may only reference declared schema fields or schema-defined ports.
