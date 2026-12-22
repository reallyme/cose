# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

# @generated from installation.proto by scripts/generate_cose_contract.mjs.

import json

HOOKS = ("pre-commit", "pre-push")
_VERSION = 1
_VERSION_FIELD = "version"
_PATHS_FIELD = "previous"


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError
    return record


def _paths(value: object) -> dict[str, str]:
    if not isinstance(value, dict) or any(
            key not in HOOKS or not isinstance(path, str) or not path or "\x00" in path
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
    return (json.dumps(record) + "\n").encode("utf-8")
