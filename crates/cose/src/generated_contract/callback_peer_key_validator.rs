// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckPeerKeyValidatorValidate = for<'a> fn(
    &'a dyn PeerKeyValidator,
    PeerCurve,
    PeerKeyUsage,
    &[u8],
) -> Result<(), ContainerError>;
const _: CheckPeerKeyValidatorValidate =
    |provider, curve, usage, public_material| provider.validate(curve, usage, public_material);
