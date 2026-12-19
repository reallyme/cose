// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckCoseVerifyMac0Detached =
    fn(CoseMac0VerifyRequest<'_>, &CoseMacKey) -> Result<VerifiedDetachedCoseMac0, CoseMac0Error>;
const _: CheckCoseVerifyMac0Detached = self::cose_verify_mac0_detached;
