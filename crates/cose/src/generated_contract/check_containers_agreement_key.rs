// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckAgreementKeyFromSlice = fn(
    &[u8],
    AgreementKeyPolicy<'_>,
    &dyn AgreementKeyProvider,
) -> Result<AgreementKey, ContainerError>;
const _: CheckAgreementKeyFromSlice = AgreementKey::from_slice;
const _: fn(&AgreementKey) -> &[u8] = AgreementKey::original_cose_key;
const _: fn(&AgreementKey) -> &[u8] = AgreementKey::public_material;
const _: fn(&AgreementKey) -> PeerCurve = AgreementKey::curve;
const _: fn(&AgreementKey) -> PeerPointEncoding = AgreementKey::point_encoding;
