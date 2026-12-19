// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

/// Execute a generated request with built-in providers.
#[must_use]
pub fn execute(request: contract::CoseOperationRequest) -> contract::CoseOperationResponseV2 {
    crate::operation_contract::execute::execute_typed(request, &crate::api::BuiltinProviders)
}

/// Execute a generated request with caller-owned, non-exporting capabilities.
#[must_use]
pub fn execute_with_providers(
    request: contract::CoseOperationRequest,
    providers: &dyn OperationProviders,
) -> contract::CoseOperationResponseV2 {
    crate::operation_contract::execute::execute_typed(request, providers)
}

/// Execute bounded protobuf bytes with caller-owned, non-exporting capabilities.
#[must_use]
pub fn execute_protobuf_with_providers(
    bytes: &[u8],
    providers: &dyn OperationProviders,
) -> zeroize::Zeroizing<Vec<u8>> {
    crate::operation_contract::execute::execute_proto_with_providers(bytes, providers)
}

/// Execute strict ProtoJSON with caller-owned, non-exporting capabilities.
#[must_use]
pub fn execute_json_with_providers(
    json: &str,
    providers: &dyn OperationProviders,
) -> zeroize::Zeroizing<Vec<u8>> {
    crate::operation_contract::execute::execute_json_with_providers(json, providers)
}

/// Execute a generated request with provider callbacks scoped to this operation.
#[must_use]
pub fn execute_with_provider_transport(
    request: contract::CoseOperationRequest,
    transport: &dyn ProviderTransport,
) -> contract::CoseOperationResponseV2 {
    execute_callback(request, transport)
}
