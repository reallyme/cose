# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

# Generated from vectors.proto by generate_vector_contracts.mjs.
import json


def _valid_RsaVectors(value: object) -> bool:
    return (
        isinstance(value, dict)
        and len(value) == 15
        and "schema" in value and isinstance(value["schema"], str)
        and "source" in value and isinstance(value["source"], str)
        and "standards" in value and (isinstance(value["standards"], list) and all(isinstance(item, str) for item in value["standards"]))
        and "public_spki" in value and isinstance(value["public_spki"], str)
        and "public_pkcs1" in value and isinstance(value["public_pkcs1"], str)
        and "wrong_public_spki" in value and isinstance(value["wrong_public_spki"], str)
        and "weak_public_spki" in value and isinstance(value["weak_public_spki"], str)
        and "below_minimum_public_spki" in value and isinstance(value["below_minimum_public_spki"], str)
        and "payload" in value and isinstance(value["payload"], str)
        and "aad" in value and isinstance(value["aad"], str)
        and "body_protected" in value and isinstance(value["body_protected"], str)
        and "counter_target" in value and isinstance(value["counter_target"], str)
        and "cases" in value and (isinstance(value["cases"], list) and all(_valid_RsaCase(item) for item in value["cases"]))
        and "max_payload_bytes" in value and (type(value["max_payload_bytes"]) is int and 0 <= value["max_payload_bytes"] <= 0xffffffff)
        and "max_signature" in value and isinstance(value["max_signature"], str)
    )


def _valid_RsaCase(value: object) -> bool:
    return (
        isinstance(value, dict)
        and len(value) == 17
        and "id" in value and isinstance(value["id"], str)
        and "registration" in value and (type(value["registration"]) is int and -2147483648 <= value["registration"] <= 2147483647)
        and "protected" in value and isinstance(value["protected"], str)
        and "signature" in value and isinstance(value["signature"], str)
        and "sign1_structure" in value and isinstance(value["sign1_structure"], str)
        and "sign1" in value and isinstance(value["sign1"], str)
        and "sign1_detached" in value and isinstance(value["sign1_detached"], str)
        and "empty_aad_sign1" in value and isinstance(value["empty_aad_sign1"], str)
        and "empty_payload_detached" in value and isinstance(value["empty_payload_detached"], str)
        and "sign" in value and isinstance(value["sign"], str)
        and "sign_structure" in value and isinstance(value["sign_structure"], str)
        and "counter" in value and isinstance(value["counter"], str)
        and "counter_structure" in value and isinstance(value["counter_structure"], str)
        and "counter0" in value and isinstance(value["counter0"], str)
        and "counter0_structure" in value and isinstance(value["counter0_structure"], str)
        and "wrong_mgf_signature" in value and (value["wrong_mgf_signature"] is None or isinstance(value["wrong_mgf_signature"], str))
        and "wrong_salt_signature" in value and (value["wrong_salt_signature"] is None or isinstance(value["wrong_salt_signature"], str))
    )


def encode_rsa_vectors(value: object) -> str:
    if not _valid_RsaVectors(value):
        raise ValueError("invalid RSA fixture")
    return json.dumps(value, allow_nan=False, indent=2) + "\n"
