// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckValidateCoseSignature = fn(Iso18013SignatureCurve, &[u8]) -> Result<(), ContainerError>;
const _: CheckValidateCoseSignature = self::validate_cose_signature;
type CheckSignatureToCose = fn(
    Iso18013SignatureCurve,
    SignatureEncoding,
    &[u8],
) -> Result<Zeroizing<Vec<u8>>, ContainerError>;
const _: CheckSignatureToCose = self::signature_to_cose;
type CheckCoseSignatureToDer =
    fn(Iso18013SignatureCurve, &[u8]) -> Result<Zeroizing<Vec<u8>>, ContainerError>;
const _: CheckCoseSignatureToDer = self::cose_signature_to_der;
