// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authoritative Buffa-generated COSE operation contract and typed execution.
//!
//! Requests, results, policy selectors and failure codes come from protobuf.
//! Borrowed Rust entrypoints are compatibility adapters to the same semantics.

pub use crate::operation_contract::providers::{BuiltinProviders, OperationProviders};
/// Schema-generated request/result types and operation discriminants.
pub use reallyme_cose_proto::generated::proto::reallyme::cose::v1 as contract;

/// Schema-defined callback transport for provider implementations in any language.
pub use crate::operation_contract::provider_transport::ProviderTransport;

include!("generated_contract/api_transport.rs");

fn execute_callback(
    request: contract::CoseOperationRequest,
    transport: &dyn ProviderTransport,
) -> contract::CoseOperationResponseV2 {
    let session = crate::operation_contract::provider_transport::Session::new(transport);
    let response = crate::operation_contract::execute::execute_typed(request, &session);
    match session.take_failure() {
        Some(error) => crate::operation_contract::response_v2::from_error(
            crate::wire::CoseWireError::from_reason(error.reason()),
        ),
        None => response,
    }
}
