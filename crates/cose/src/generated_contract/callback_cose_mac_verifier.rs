// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckCoseMacVerifierAlgorithm = for<'a> fn(&'a dyn CoseMacVerifier) -> CoseMacAlgorithm;
const _: CheckCoseMacVerifierAlgorithm = |provider| provider.algorithm();
type CheckCoseMacVerifierVerify =
    for<'a> fn(&'a dyn CoseMacVerifier, &[u8], &[u8]) -> Result<(), CoseMac0Error>;
const _: CheckCoseMacVerifierVerify = |provider, message, tag| provider.verify(message, tag);
