// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckAgreementKeyFromPublicKey = fn(
    PeerCurve,
    &[u8],
    PeerPointEncoding,
    AgreementKeyPolicy<'_>,
    &dyn AgreementKeyProvider,
) -> Result<AgreementKey, ContainerError>;
const _: CheckAgreementKeyFromPublicKey = AgreementKey::from_public_key;
