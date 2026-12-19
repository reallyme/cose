// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckAgreementKeyProviderNormalizePublicKey =
    for<'a> fn(
        &'a dyn AgreementKeyProvider,
        PeerCurve,
        &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ContainerError>;
const _: CheckAgreementKeyProviderNormalizePublicKey =
    |provider, curve, public_material| provider.normalize_public_key(curve, public_material);
