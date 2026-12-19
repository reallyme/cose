// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

/// Execute bounded protobuf bytes with built-in providers.
pub fn execute_operation_proto(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    crate::operation_contract::execute::execute_proto_with_providers(
        bytes,
        &crate::api::BuiltinProviders,
    )
}

/// Execute strict ProtoJSON with built-in providers.
pub fn execute_operation_proto_json(json: &str) -> Zeroizing<Vec<u8>> {
    crate::operation_contract::execute::execute_json_with_providers(
        json,
        &crate::api::BuiltinProviders,
    )
}

/// Validate a response independently. Use [`decode_operation_response_for_request`] to check request pairing.
///
/// # Errors
/// Returns a generated error outcome for malformed, oversized or inconsistent input.
pub fn decode_operation_response(
    bytes: &[u8],
) -> Result<CoseOperationResponseV2, CoseOperationResponseV2> {
    crate::operation_contract::response_v2::decode(bytes)
}

/// Decode a response and verify its result branch matches the request.
///
/// # Errors
/// Returns a generated error outcome for malformed, oversized or inconsistent input.
pub fn decode_operation_response_for_request(
    request: &CoseOperationRequest,
    bytes: &[u8],
) -> Result<CoseOperationResponseV2, CoseOperationResponseV2> {
    crate::operation_contract::response_v2::decode_for_request(request, bytes)
}

/// Decode an error and validate its branch and reason.
///
/// # Errors
/// Returns a generated error outcome for malformed, oversized or inconsistent input.
pub fn decode_cose_error(bytes: &[u8]) -> Result<CoseErrorProto, CoseOperationResponseV2> {
    decode_validated_error(bytes)
}
