// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckProviderTransportRegistry =
    for<'a> fn(&'a dyn ProviderTransport) -> &'a contract::CoseProviderRegistry;
const _: CheckProviderTransportRegistry = |provider| provider.registry();
type CheckProviderTransportCall = for<'a> fn(
    &'a dyn ProviderTransport,
    contract::CoseProviderCallRequest,
) -> contract::CoseProviderCallResponse;
const _: CheckProviderTransportCall = |provider, request| provider.call(request);
