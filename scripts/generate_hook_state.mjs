// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

export const hookStatePath = "scripts/hook_installation.py";

// Installed Git hooks run without the build environment. Derive their v1
// JSON codec from the Buf descriptor, using only the Python standard library.
export function hookState(file) {
  const messages = file.messageType ?? [];
  const installation = messages.find(item => item.name === "Installation");
  const previous = messages.find(item => item.name === "PreviousHooks");
  const version = installation?.field?.find(field => field.number === 1);
  const paths = installation?.field?.find(field => field.number === 2);
  if (file.package !== "reallyme.cose.hooks.v1" || file.service || file.enumType ||
      messages.length !== 2 || installation?.field?.length !== 2 ||
      version?.type !== "TYPE_UINT32" || version.label !== "LABEL_REQUIRED" || version.defaultValue !== "1" ||
      paths?.type !== "TYPE_MESSAGE" || paths.label !== "LABEL_REQUIRED" ||
      paths.typeName !== ".reallyme.cose.hooks.v1.PreviousHooks" ||
      ![version, paths].every(field => /^[a-z][a-z0-9_]*$/u.test(field.jsonName)) ||
      !previous?.field?.length) throw new TypeError("invalid hook installation schema");
  const hooks = previous.field.map(field => {
    if (field.type !== "TYPE_STRING" || field.label !== "LABEL_OPTIONAL" ||
        field.jsonName !== field.name.replaceAll("_", "-") || !/^pre-[a-z]+$/u.test(field.jsonName) ||
        field.oneofIndex !== undefined || field.defaultValue !== undefined) {
      throw new TypeError("invalid previous hook path");
    }
    return field.jsonName;
  });
  // A schema extension must not install an additional executable hook
  // until the runner defines its invocation and stdin handling.
  if (hooks.length !== 2 || !hooks.includes("pre-commit") || !hooks.includes("pre-push")) {
    throw new TypeError("unsupported installation hook set");
  }
  return `# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

# @generated from installation.proto by scripts/generate_cose_contract.mjs.

import json

HOOKS = (${hooks.map(name => `"${name}"`).join(", ")})
_VERSION = ${version.defaultValue}
_VERSION_FIELD = "${version.jsonName}"
_PATHS_FIELD = "${paths.jsonName}"


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError
    return record


def _paths(value: object) -> dict[str, str]:
    if not isinstance(value, dict) or any(
            key not in HOOKS or not isinstance(path, str) or not path or "\\x00" in path
            for key, path in value.items()):
        raise ValueError
    return value


def decode_installation(data: bytes) -> dict[str, str]:
    try:
        record = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    except RecursionError:
        raise ValueError from None
    if not isinstance(record, dict) or record.keys() != {_VERSION_FIELD, _PATHS_FIELD}:
        raise ValueError
    version = record[_VERSION_FIELD]
    if type(version) is not int or version != _VERSION:
        raise ValueError
    return _paths(record[_PATHS_FIELD])


def encode_installation(previous: dict[str, str]) -> bytes:
    record = {_VERSION_FIELD: _VERSION, _PATHS_FIELD: _paths(previous)}
    return (json.dumps(record) + "\\n").encode("utf-8")
`;
}
