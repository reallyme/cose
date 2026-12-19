// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckIso18013VerifierSuite = for<'a> fn(&'a dyn Iso18013Verifier) -> Iso18013SignatureSuite;
const _: CheckIso18013VerifierSuite = |provider| provider.suite();
type CheckIso18013VerifierVerify =
    for<'a> fn(&'a dyn Iso18013Verifier, &[u8], &[u8]) -> Result<(), CoseError>;
const _: CheckIso18013VerifierVerify =
    |provider, sig_structure, signature| provider.verify(sig_structure, signature);
