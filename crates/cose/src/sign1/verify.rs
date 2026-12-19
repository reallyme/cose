// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::sign1::cose_type::CoseTypeExt;
use coset::CoseSign1;
use reallyme_crypto::core::Algorithm;
use reallyme_crypto::dispatch::verify;

use crate::error::signature_error_from_algorithm_error;
use crate::failure::CoseFailure;
use crate::policy::{validate_cose_sign1_policy, CosePolicy};
use crate::CoseError;

use super::build_sig_structure::build_received_sig_structure;
use super::convert_signature::backend_signature_from_cose;
use super::cose_type::CoseType;
use super::decode::{
    decode_cose_sign1, decode_cose_sign1_with_x5chain, validate_cose_sign1_structure,
    DecodedCoseSign1WithX5Chain,
};
use super::sign::X5ChainHeaderPlacement;
use super::types::{CoseSign1DetachedVerifyInput, CoseSign1KeyResolution, CoseSign1VerifyInput};
use crate::limits::validate_detached_payload_with_limit;
use zeroize::Zeroizing;

use crate::algorithm::CoseSignatureAlgorithm;

#[cfg(feature = "wire")]
pub(crate) use super::verify_x5chain::verify_with_certificate as verify_x5chain_with_certificate;

#[cfg(kani)]
#[path = "verify_authentication_gate_proof_tests.rs"]
mod verification;

#[cfg(test)]
#[cfg(not(kani))]
#[path = "verify_x5chain_wire_tests.rs"]
mod x5chain_wire_tests;

#[cfg(kani)]
#[path = "verify_x5chain_wire_tests.rs"]
mod x5chain_wire_tests;

/// Verified COSE_Sign1 attached payload and protected-header metadata.
pub use crate::generated_contract::VerifiedCoseSign1;

/// Verified COSE_Sign1 protected-header metadata for detached payloads.
pub use crate::generated_contract::VerifiedDetachedCoseSign1;

/// Verified COSE_Sign1 payload and RFC 9360 certificate path.
pub use crate::generated_contract::VerifiedCoseSign1WithX5Chain;

include!("../generated_contract/sign1_verify.rs");

// All native resolvers transfer ownership of any returned bytes. Guard them
// before key validation, including for a rejected certificate path.
fn resolved_key(key: Option<Vec<u8>>) -> CoseSign1KeyResolution {
    match key {
        Some(bytes) => CoseSign1KeyResolution::Resolved(Zeroizing::new(bytes)),
        None => CoseSign1KeyResolution::NotResolved,
    }
}

pub(crate) fn verify_cose_sign1_x5chain(
    cose_bytes: &[u8],
    policy: &CosePolicy,
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[Vec<u8>]) -> Option<Vec<u8>>,
) -> Result<VerifiedCoseSign1WithX5Chain, CoseError> {
    let decoded = decode_cose_sign1_with_x5chain(cose_bytes, policy.max_cose_sign1_bytes())?;
    let (metadata, x5chain_header_placement) =
        verify_x5chain_signature(&decoded, policy, public_key_resolver)?;
    super::verify_x5chain::finish(decoded, metadata, x5chain_header_placement)
}

// Keep the decoded chain under its original owner until verification
// succeeds. This lets the trust resolver borrow the exact decoded chain.
fn verify_x5chain_signature(
    decoded: &DecodedCoseSign1WithX5Chain,
    policy: &CosePolicy,
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[Vec<u8>]) -> Option<Vec<u8>>,
) -> Result<(VerifiedDetachedCoseSign1, X5ChainHeaderPlacement), CoseError> {
    super::verify_x5chain::verify_signature(decoded, policy, |algorithm, _, chain| {
        resolved_key(public_key_resolver(algorithm, chain))
    })
}

pub(crate) fn verify_cose_sign1(
    input: CoseSign1VerifyInput<'_>,
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[u8]) -> CoseSign1KeyResolution,
) -> Result<VerifiedCoseSign1, CoseFailure> {
    validate_detached_payload_with_limit(
        input.external_aad,
        input.policy.max_external_aad_bytes(),
    )?;
    let decoded = decode_cose_sign1(input.cose_sign1, input.policy.max_cose_sign1_bytes())?;
    let mut cose = decoded.cose;
    let payload = cose
        .inner()
        .payload
        .as_ref()
        .ok_or(CoseError::MissingPayload)?;
    let metadata = verify_cose_signature(
        cose.inner(),
        decoded.tagged,
        input.external_aad,
        payload,
        input.policy,
        public_key_resolver,
    )?;
    let payload = cose
        .inner_mut()
        .payload
        .take()
        .ok_or(CoseError::MissingPayload)?;

    Ok(VerifiedCoseSign1 {
        payload: Zeroizing::new(payload),
        alg: metadata.alg,
        cose_algorithm: metadata.cose_algorithm,
        kid: metadata.kid,
        cose_type: metadata.cose_type,
    })
}

pub(crate) struct VerifiedExternalSign1 {
    pub(crate) verified: VerifiedCoseSign1,
    pub(crate) certificates: Zeroizing<Vec<Vec<u8>>>,
    pub(crate) placement: Option<X5ChainHeaderPlacement>,
}

pub(crate) fn verify_external(
    encoded: &[u8],
    detached: Option<&[u8]>,
    aad: &[u8],
    policy: &CosePolicy,
    resolver: impl FnOnce(CoseSignatureAlgorithm, &[u8]) -> CoseSign1KeyResolution,
) -> Result<VerifiedExternalSign1, CoseFailure> {
    if let Some(detached_payload) = detached {
        validate_detached_payload_with_limit(
            detached_payload,
            policy.max_detached_payload_bytes(),
        )?;
    }
    validate_detached_payload_with_limit(aad, policy.max_external_aad_bytes())?;
    let mut decoded = decode_cose_sign1_with_x5chain(encoded, policy.max_cose_sign1_bytes())?;
    if decoded.x5chain_placement == Some(X5ChainHeaderPlacement::Unprotected)
        && !policy.allow_unprotected_x5chain()
    {
        return Err(CoseError::UnprotectedHeaderNotAllowed.into());
    }
    let payload = match (decoded.cose.inner().payload.as_deref(), detached) {
        (Some(payload), None) | (None, Some(payload)) => payload,
        (None, None) => return Err(CoseError::MissingPayload.into()),
        (Some(_), Some(_)) => return Err(CoseError::InvalidFormat.into()),
    };
    let metadata = verify_cose_signature(
        decoded.cose.inner(),
        decoded.tagged,
        aad,
        payload,
        policy,
        resolver,
    )?;
    Ok(VerifiedExternalSign1 {
        verified: VerifiedCoseSign1 {
            payload: Zeroizing::new(decoded.cose.inner_mut().payload.take().unwrap_or_default()),
            alg: metadata.alg,
            cose_algorithm: metadata.cose_algorithm,
            kid: metadata.kid,
            cose_type: metadata.cose_type,
        },
        certificates: decoded.x5chain_der,
        placement: decoded.x5chain_placement,
    })
}

pub(crate) fn verify_detached_cose_sign1(
    input: CoseSign1DetachedVerifyInput<'_>,
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[u8]) -> CoseSign1KeyResolution,
) -> Result<VerifiedDetachedCoseSign1, CoseFailure> {
    validate_detached_payload_with_limit(input.payload, input.policy.max_detached_payload_bytes())?;
    validate_detached_payload_with_limit(
        input.external_aad,
        input.policy.max_external_aad_bytes(),
    )?;
    let decoded = decode_cose_sign1(input.cose_sign1, input.policy.max_cose_sign1_bytes())?;
    let cose = decoded.cose;
    if cose.inner().payload.is_some() {
        return Err(CoseFailure::from(CoseError::InvalidFormat));
    }

    verify_cose_signature(
        cose.inner(),
        decoded.tagged,
        input.external_aad,
        input.payload,
        input.policy,
        public_key_resolver,
    )
}

pub(super) fn verify_cose_signature(
    cose: &CoseSign1,
    tagged: bool,
    external_aad: &[u8],
    payload: &[u8],
    policy: &CosePolicy,
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[u8]) -> CoseSign1KeyResolution,
) -> Result<VerifiedDetachedCoseSign1, CoseFailure> {
    validate_detached_payload_with_limit(payload, policy.max_detached_payload_bytes())?;
    validate_detached_payload_with_limit(external_aad, policy.max_external_aad_bytes())?;
    validate_cose_sign1_structure(cose)?;
    validate_cose_sign1_policy(cose, tagged, policy)?;

    let cose_alg = cose
        .protected
        .header
        .alg
        .as_ref()
        .ok_or(CoseError::UnsupportedAlgorithm)?;
    let cose_algorithm = crate::key::map_algorithm::cose_to_signature_algorithm(cose_alg)?;
    let alg = cose_algorithm.crypto_algorithm()?;

    let kid: &[u8] = &cose.protected.header.key_id;
    let cose_type = CoseType::from_protected_header(&cose.protected.header)?;
    // Key stores must resolve the algorithm and identifier as one tuple. This
    // prevents a shared kid from selecting bytes belonging to another key
    // family and keeps that invariant independent of backend key-shape checks.
    let public_key = match public_key_resolver(cose_algorithm, kid) {
        CoseSign1KeyResolution::Resolved(public_key) => public_key,
        CoseSign1KeyResolution::NotResolved => {
            return Err(CoseFailure::from(CoseError::KeyNotResolved));
        }
        #[cfg(feature = "wire")]
        CoseSign1KeyResolution::KidMismatch => {
            return Err(CoseFailure::sign1_kid_key_mismatch());
        }
        #[cfg(feature = "wire")]
        CoseSign1KeyResolution::AlgorithmMismatch => {
            return Err(CoseFailure::from(CoseError::from(
                crate::error::CoseErrorReason::KeyAlgorithmMismatch,
            )));
        }
        #[cfg(feature = "wire")]
        CoseSign1KeyResolution::Rejected(error) => return Err(CoseFailure::from(error)),
    };

    // RFC 9052 §4.4: the Sig_structure must carry the protected header bstr
    // exactly as received, not a re-encoding of the parsed header.
    let to_verify = build_received_sig_structure(&cose.protected, external_aad, payload)?;
    let backend_signature = backend_signature_from_cose(alg, &cose.signature)?;

    verify_signature_with_backend(alg, &public_key, &to_verify, &backend_signature)?;

    Ok(VerifiedDetachedCoseSign1 {
        alg,
        cose_algorithm,
        kid: Zeroizing::new(kid.to_vec()),
        cose_type,
    })
}

// Translate provider errors at the boundary so the verification flow can be
// checked against a typed provider result independent of the provider version.
fn verify_signature_with_backend(
    algorithm: Algorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CoseError> {
    verify(algorithm, public_key, message, signature).map_err(signature_error_from_algorithm_error)
}
