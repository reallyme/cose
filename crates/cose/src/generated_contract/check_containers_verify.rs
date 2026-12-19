// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckVerifyContainer = fn(
    ContainerVerifyRequest<'_>,
    VerificationSource<'_>,
) -> Result<VerifiedContainer, ContainerError>;
const _: CheckVerifyContainer = self::verify_container;
