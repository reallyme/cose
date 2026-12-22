// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Only the JSON fixture envelopes are shared. The auditor must never depend
// on the implementation that computes the bytes inside those envelopes.
const namespace = "reallyme.cose.vectors.v1";
const audit = "tools/vector-audit/src/vector_contract.rs";
const goldens = "tools/vector-goldens/src/vector_contract.rs";
const python = "scripts/gen/rsa_vectors.py";
export const vectorPaths = [audit, goldens, python];

function option(item, name) {
  return item.options?.[`[${namespace}.${name}]`];
}

function reference(field) {
  const prefix = `.${namespace}.`;
  if (!field.typeName?.startsWith(prefix)) throw new TypeError("foreign vector type");
  return field.typeName.slice(prefix.length);
}

function fieldSource(field, writing) {
  const attributes = [];
  let type;
  switch (field.type) {
    case "TYPE_STRING": type = "String"; break;
    case "TYPE_BOOL": type = "bool"; break;
    case "TYPE_UINT64": type = "u64"; break;
    case "TYPE_MESSAGE":
    case "TYPE_ENUM": type = reference(field); break;
    default: throw new TypeError("unsupported vector field type");
  }
  if (field.oneofIndex !== undefined || field.defaultValue !== undefined ||
      (option(field, "emit_null") && field.label !== "LABEL_OPTIONAL")) {
    throw new TypeError("unsupported vector field presence");
  }
  switch (field.label) {
    case "LABEL_REQUIRED": break;
    case "LABEL_REPEATED": type = `Vec<${type}>`; break;
    case "LABEL_OPTIONAL":
      type = `Option<${type}>`;
      if (writing && !option(field, "emit_null")) attributes.push('#[serde(skip_serializing_if = "Option::is_none")]');
      break;
    default: throw new TypeError("unsupported vector field label");
  }
  attributes.push(`pub(crate) ${field.name}: ${type},`);
  return attributes.join("\n");
}

function contracts(file, writing) {
  const messages = new Map(file.messageType.map(message => [message.name, message]));
  const enums = new Map(file.enumType.filter(item => item.name !== "FileMode").map(item => [item.name, item]));
  const modes = new Map();
  const declarations = [`// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// @generated from vectors.proto by scripts/generate_cose_contract.mjs.
`];
  if (!writing) declarations.push(`pub(crate) trait VectorFile: Sized {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error>;
  }`);

  // Derive the required traits from the actual file roots. In particular,
  // the audit binary never acquires a serializer and cannot update fixtures.
  function visit(name, mode) {
    if (modes.get(name) === mode) return;
    if (modes.has(name)) throw new TypeError("conflicting vector projections");
    modes.set(name, mode);
    const message = messages.get(name);
    if (!message) {
      if (!enums.has(name)) throw new TypeError("unknown vector type");
      return;
    }
    if (message.nestedType || message.enumType || message.oneofDecl || message.extensionRange) {
      throw new TypeError("unsupported nested vector contract");
    }
    for (const field of message.field) {
      if (field.typeName) visit(reference(field), mode);
    }
  }
  for (const message of messages.values()) {
    const mode = option(message, "vector_file")?.replace(/^FILE_MODE_/u, "");
    if (mode === undefined) continue;
    if (mode === "PYTHON") {
      visit(message.name, mode);
      continue;
    }
    if (!["AUDIT", "GENERATE", "REGENERATE"].includes(mode)) throw new TypeError("unknown vector file mode");
    if (writing && mode === "AUDIT") continue;
    visit(message.name, writing ? mode : "AUDIT");
  }

  for (const [name, mode] of modes) {
    if (mode === "PYTHON") continue;
    const traits = [];
    if (mode !== "GENERATE") traits.push("serde::Deserialize");
    if (writing) traits.push("serde::Serialize");
    const item = enums.get(name);
    if (item) {
      // Unspecified is a protobuf sentinel, never a permitted fixture value.
      const prefix = item.name.replace(/[a-z][A-Z]/gu, pair => pair[0] + "_" + pair[1]).toUpperCase() + "_";
      const [sentinel, ...values] = item.value;
      if (sentinel.number !== 0 || sentinel.name !== prefix + "UNSPECIFIED" || !values.length) {
        throw new TypeError("invalid vector enum sentinel");
      }
      const variants = values.map(value => {
        if (!value.name.startsWith(prefix)) throw new TypeError("invalid vector enum prefix");
        const name = value.name.slice(prefix.length);
        if (!/^[A-Z][A-Z0-9]*(?:_[A-Z][A-Z0-9]*)*$/u.test(name)) throw new TypeError("invalid vector enum");
        const variant = name.split("_").map(word => word[0] + word.slice(1).toLowerCase()).join("");
        return `#[serde(rename = "${name.toLowerCase()}")] ${variant},`;
      });
      declarations.push(`#[derive(Clone, Copy, Debug, Eq, PartialEq, ${traits.join(", ")})]
pub(crate) enum ${name} { ${variants.join("\n")} }`);
      continue;
    }
    const message = messages.get(name);
    const fields = message.field.filter(field => {
      if (!option(field, "description_only")) return true;
      if (!option(message, "vector_file") || field.type !== "TYPE_STRING" ||
          !["schema", "suite", "note"].includes(field.name)) throw new TypeError("invalid vector description");
      return writing;
    });
    const attributes = [`#[derive(${traits.join(", ")})]`];
    if (option(message, "json_array")) {
      if (fields.length !== 1 || fields[0].label !== "LABEL_REPEATED") throw new TypeError("invalid vector array");
      attributes.push("#[serde(transparent)]");
    }
    declarations.push(`${attributes.join("\n")}
pub(crate) struct ${name} { ${fields.map(field => fieldSource(field, writing)).join("\n")} }`);
    if (!option(message, "vector_file")) continue;
    if (mode !== "GENERATE") {
      const owner = writing ? "impl" : "impl VectorFile for";
      const visibility = writing ? "pub(crate) " : "";
      declarations.push(`${owner} ${name} {
        ${visibility}fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
          serde_json::from_slice(bytes)
        }
      }`);
    }
    if (writing) declarations.push(`impl ${name} {
      pub(crate) fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\\n');
        Ok(bytes)
      }
    }`);
  }
  if (!writing && modes.size !== messages.size + enums.size) throw new TypeError("unreachable vector contract");
  return declarations.join("\n\n") + "\n";
}

export function vectorContracts(descriptor) {
  const [file] = descriptor.file;
  if (descriptor.file.length !== 1 || file.package !== namespace || file.service) {
    throw new TypeError("invalid vector descriptor");
  }
  return new Map([[audit, contracts(file, false)], [goldens, contracts(file, true)], [python, pythonWriter(file)]]);
}

// The Python fixture writer consumes the same proto2 presence and null
// annotations without importing the implementations under test.
function pythonWriter(file) {
  const types = new Map([
    ["TYPE_STRING", item => `isinstance(${item}, str)`],
    ["TYPE_INT32", item => `(type(${item}) is int and -2147483648 <= ${item} <= 2147483647)`],
    ["TYPE_UINT32", item => `(type(${item}) is int and 0 <= ${item} <= 0xffffffff)`],
  ]);
  const messages = new Map(file.messageType.map(message => [message.name, message]));
  const definitions = new Map();
  function emit(name) {
    if (definitions.has(name)) return;
    const message = messages.get(name);
    if (!message || !/^[A-Z][A-Za-z0-9]*$/u.test(name) || !message.field.length) {
      throw new TypeError("invalid fixture type");
    }
    // Only acyclic envelopes can be emitted as bounded validation predicates.
    definitions.set(name, null);
    const checks = message.field.map(field => {
      if (!/^[a-z][a-z0-9_]*$/u.test(field.name) || field.defaultValue !== undefined ||
          Boolean(option(field, "emit_null")) !== (field.label === "LABEL_OPTIONAL")) {
        throw new TypeError("unsupported fixture field");
      }
      const key = `value["${field.name}"]`;
      const repeated = field.label === "LABEL_REPEATED";
      let check = types.get(field.type);
      if (field.type === "TYPE_MESSAGE") {
        const nested = reference(field);
        if (definitions.get(nested) === null) throw new TypeError("recursive fixture type");
        emit(nested);
        check = item => `_valid_${nested}(${item})`;
      }
      if (!check) throw new TypeError("unsupported fixture type");
      let condition = repeated
        ? `(isinstance(${key}, list) and all(${check("item")} for item in ${key}))`
        : check(key);
      if (field.label === "LABEL_OPTIONAL") condition = `(${key} is None or ${condition})`;
      return `"${field.name}" in value and ${condition}`;
    });
    definitions.set(name, `def _valid_${name}(value: object) -> bool:
    return (
        isinstance(value, dict)
        and len(value) == ${checks.length}
        and ${checks.join("\n        and ")}
    )`);
  }
  const roots = file.messageType.filter(message => option(message, "vector_file") === "FILE_MODE_PYTHON");
  if (roots.length !== 1 || roots[0].name !== "RsaVectors") throw new TypeError("missing RSA fixture contract");
  emit(roots[0].name);
  return `# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

# Generated from vectors.proto by generate_vector_contracts.mjs.
import json


${[...definitions.values()].join("\n\n\n")}


def encode_rsa_vectors(value: object) -> str:
    if not _valid_RsaVectors(value):
        raise ValueError("invalid RSA fixture")
    return json.dumps(value, allow_nan=False, indent=2) + "\\n"
`;
}
