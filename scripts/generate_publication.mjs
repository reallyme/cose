// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readFileSync } from "node:fs";

export const publicationPath = "scripts/gen/publication.mjs";
const namespace = "reallyme.cose.publication.v1";
const option = (value, name) => value.options?.[`[${namespace}.${name}]`] === true;

const scalar = new Map([
  ["TYPE_STRING", "text"], ["TYPE_BOOL", "boolean"], ["TYPE_UINT64", "safeId"], ["TYPE_UINT32", "uint32"],
]);

// These are the native JSON formats emitted by external commands. In
// particular, a numeric string cannot stand in for an exact run identifier.
export function publicationReader(document) {
  const [file] = document.file;
  if (document.file.length !== 1 || file.package !== namespace || file.service || file.enumType ||
      !file.messageType?.length) throw new TypeError("invalid publication schema");
  const messages = new Map(file.messageType.map(item => ["." + namespace + "." + item.name, item]));
  const validators = new Map();
  const readers = [];
  function visit(message, ancestors) {
    if (!message?.field?.length || !/^[A-Z][a-zA-Z0-9]*$/u.test(message.name) || message.nestedType ||
        ancestors.includes(message)) throw new TypeError("invalid publication message");
    const name = "is" + message.name;
    if (validators.has(name)) return name;
    const keys = new Set();
    const fields = message.field.map(field => {
      const key = field.jsonName;
      const repeated = field.label === "LABEL_REPEATED";
      if (typeof key !== "string" || !/^[a-z][a-zA-Z0-9_]*$/u.test(key) || keys.has(key) ||
          (!repeated && field.label !== "LABEL_OPTIONAL") || (!repeated && option(field, "absent_list")) ||
          (field.oneofIndex !== undefined && !field.proto3Optional)) throw new TypeError("invalid publication field");
      keys.add(key);
      let type = scalar.get(field.type);
      if (field.type === "TYPE_MESSAGE") {
        type = field.typeName === ".google.protobuf.ListValue" ? "Array.isArray" :
          visit(messages.get(field.typeName), [...ancestors, message]);
      }
      if (!type) throw new TypeError("unsupported publication field");
      const nullable = option(field, "nullable");
      const optional = field.proto3Optional || option(field, "absent_list");
      const value = "value." + key;
      let check = repeated ? `(Array.isArray(${value}) && ${value}.every(${type}))` : `${type}(${value})`;
      if (nullable) check = `(${value} === null || ${check})`;
      const present = `Object.hasOwn(value, "${key}")`;
      return optional ? `(!${present} || ${check})` : `${present} && ${check}`;
    });
    // These records are owned by the generator. Extra keys usually indicate
    // a misspelled annotation and must not silently change a projection.
    if (message.name.startsWith("Rust") || message.name.startsWith("Projection")) {
      const allowed = [...keys].map(key => `"${key}"`).join(", ");
      fields.unshift(`Object.keys(value).every(key => [${allowed}].includes(key))`);
    }
    validators.set(name, `const ${name} = value => object(value) &&\n  ${fields.join(" &&\n  ")};`);
    return name;
  }
  for (const message of file.messageType) {
    if (!option(message, "input")) continue;
    const check = visit(message, []);
    readers.push(`export function decode${message.name}(source) {
  const value = JSON.parse(source);
  if (!${check}(value)) throw new TypeError("invalid ${message.name} record");
  return value;
}`);
  }
  visit(messages.get("." + namespace + ".ProjectionInventory"), []);
  if (validators.size !== file.messageType.length) throw new TypeError("unreachable publication schema");
  const definitions = Array.from(validators.values()).join("\n\n");
  const header = readFileSync(new URL(import.meta.url), "utf8").split(/\r?\n/u).slice(0, 3).join("\n");
  return `${header}

// Generated from publication.proto by generate_publication.mjs.
const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
const text = value => typeof value === "string";
const boolean = value => typeof value === "boolean";
const uint32 = value => Number.isInteger(value) && value >= 0 && value <= 0xffffffff;
const safeId = value => Number.isSafeInteger(value) && value >= 0;

${definitions}

function digestPairs(entries) {
  if (entries.length === 0) throw new TypeError("empty projection inventory");
  return Array.from(entries, ({ path, sha256 }, i) => {
    if (!/^[a-zA-Z0-9_.+@/-]+$/u.test(path) || path.split("/").some(part => !part || part === "." || part === "..") ||
        (i > 0 && path <= entries[i - 1].path) || !/^[a-f0-9]{64}$/u.test(sha256)) {
      throw new TypeError("invalid projection digest");
    }
    return [path, sha256];
  });
}

export function encodeProjectionInventory(value) {
  if (!isProjectionInventory(value) || value.version !== 1) throw new TypeError("invalid projection inventory");
  const { version, inputs, outputs } = value;
  return JSON.stringify({ version, inputs: digestPairs(inputs), outputs: digestPairs(outputs) }, null, 2) + "\\n";
}

${readers.join("\n\n")}
`;
}
