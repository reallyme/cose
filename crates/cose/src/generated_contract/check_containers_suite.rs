// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckSignatureSuiteIso = fn(Legacy, Curve) -> Result<SignatureSuite, ContainerError>;
const _: CheckSignatureSuiteIso = SignatureSuite::iso;
const _: fn(CoseSignatureAlgorithm) -> Result<SignatureSuite, ContainerError> =
    SignatureSuite::modern;
const _: fn(SignatureSuite) -> CoseSignatureAlgorithm = SignatureSuite::registration;
const _: fn(SignatureSuite) -> Curve = SignatureSuite::curve;
type CheckSignatureSuiteNew =
    fn(Iso18013SignatureAlgorithm, Iso18013SignatureCurve) -> Result<SignatureSuite, CoseError>;
const _: CheckSignatureSuiteNew = SignatureSuite::new;
const _: fn(SignatureSuite) -> Iso18013SignatureAlgorithm = SignatureSuite::algorithm;
const _: fn(SignatureSuite) -> bool = SignatureSuite::has_builtin_provider;
