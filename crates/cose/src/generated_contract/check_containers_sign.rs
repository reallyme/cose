// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckSignContainer =
    fn(ContainerSignRequest<'_>, &dyn ContainerSigner) -> Result<SignedContainer, ContainerError>;
const _: CheckSignContainer = self::sign_container;
