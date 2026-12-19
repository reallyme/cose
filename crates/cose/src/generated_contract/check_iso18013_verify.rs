// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckCoseVerifyIso18013Sign1 =
    fn(Iso18013Sign1Request<'_>, &dyn Iso18013Verifier) -> Result<VerifiedIso18013Sign1, CoseError>;
const _: CheckCoseVerifyIso18013Sign1 = self::cose_verify_iso18013_sign1;
