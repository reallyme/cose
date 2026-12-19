// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

/// Verify COSE_Sign1 with an attached payload.
///
/// Authorize the exact COSE registration and protected kid together. A common
/// primitive does not make registrations such as ES256 and ESP256 interchangeable.
///
/// # Errors
/// Returns [`CoseError`] for invalid input, policy, trust resolution, key or signature.
pub fn cose_verify1(
    cose_bytes: &[u8],
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[u8]) -> Option<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    cose_verify1_with_exact_algorithm(cose_bytes, &[], &CosePolicy::default(), public_key_resolver)
        .map(|verified| verified.payload)
}

/// Verify COSE_Sign1 with an attached payload.
///
/// Authorize the exact COSE registration and protected kid together. A common
/// primitive does not make registrations such as ES256 and ESP256 interchangeable.
///
/// # Errors
/// Returns [`CoseError`] for invalid input, policy, trust resolution, key or signature.
pub fn cose_verify1_with_metadata(
    cose_bytes: &[u8],
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[u8]) -> Option<Vec<u8>>,
) -> Result<VerifiedCoseSign1, CoseError> {
    cose_verify1_with_exact_algorithm(cose_bytes, &[], &CosePolicy::default(), public_key_resolver)
}

/// Verify COSE_Sign1 with an attached payload.
///
/// Authorize the exact COSE registration and protected kid together. A common
/// primitive does not make registrations such as ES256 and ESP256 interchangeable.
///
/// # Errors
/// Returns [`CoseError`] for invalid input, policy, trust resolution, key or signature.
pub fn cose_verify1_with_policy(
    cose_bytes: &[u8],
    policy: &CosePolicy,
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[u8]) -> Option<Vec<u8>>,
) -> Result<VerifiedCoseSign1, CoseError> {
    cose_verify1_with_exact_algorithm(cose_bytes, &[], policy, public_key_resolver)
}

/// Verify COSE_Sign1 with an attached payload.
///
/// Authorize the exact COSE registration and protected kid together. A common
/// primitive does not make registrations such as ES256 and ESP256 interchangeable.
///
/// # Errors
/// Returns [`CoseError`] for invalid input, policy, trust resolution, key or signature.
pub fn cose_verify1_with_policy_and_external_aad(
    cose_bytes: &[u8],
    external_aad: &[u8],
    policy: &CosePolicy,
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[u8]) -> Option<Vec<u8>>,
) -> Result<VerifiedCoseSign1, CoseError> {
    cose_verify1_with_exact_algorithm(cose_bytes, external_aad, policy, public_key_resolver)
}

/// Verify COSE_Sign1 with an attached payload.
///
/// Authorize the exact COSE registration and protected kid together. A common
/// primitive does not make registrations such as ES256 and ESP256 interchangeable.
///
/// # Errors
/// Returns [`CoseError`] for invalid input, policy, trust resolution, key or signature.
pub fn cose_verify1_with_exact_algorithm(
    cose_bytes: &[u8],
    external_aad: &[u8],
    policy: &CosePolicy,
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[u8]) -> Option<Vec<u8>>,
) -> Result<VerifiedCoseSign1, CoseError> {
    verify_cose_sign1(
        CoseSign1VerifyInput::new(cose_bytes, external_aad, policy),
        |algorithm, kid| resolved_key(public_key_resolver(algorithm, kid)),
    )
    .map_err(CoseFailure::into_native_error)
}

/// Verify COSE_Sign1 with a detached payload.
///
/// Authorize the exact COSE registration and protected kid together. A common
/// primitive does not make registrations such as ES256 and ESP256 interchangeable.
///
/// # Errors
/// Returns [`CoseError`] for invalid input, policy, trust resolution, key or signature.
pub fn cose_verify1_detached(
    cose_bytes: &[u8],
    payload: &[u8],
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[u8]) -> Option<Vec<u8>>,
) -> Result<(), CoseError> {
    cose_verify1_detached_with_exact_algorithm(
        cose_bytes,
        payload,
        &[],
        &CosePolicy::default(),
        public_key_resolver,
    )
    .map(|_| ())
}

/// Verify COSE_Sign1 with a detached payload.
///
/// Authorize the exact COSE registration and protected kid together. A common
/// primitive does not make registrations such as ES256 and ESP256 interchangeable.
///
/// # Errors
/// Returns [`CoseError`] for invalid input, policy, trust resolution, key or signature.
pub fn cose_verify1_detached_with_metadata(
    cose_bytes: &[u8],
    payload: &[u8],
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[u8]) -> Option<Vec<u8>>,
) -> Result<VerifiedDetachedCoseSign1, CoseError> {
    cose_verify1_detached_with_exact_algorithm(
        cose_bytes,
        payload,
        &[],
        &CosePolicy::default(),
        public_key_resolver,
    )
}

/// Verify COSE_Sign1 with a detached payload.
///
/// Authorize the exact COSE registration and protected kid together. A common
/// primitive does not make registrations such as ES256 and ESP256 interchangeable.
///
/// # Errors
/// Returns [`CoseError`] for invalid input, policy, trust resolution, key or signature.
pub fn cose_verify1_detached_with_policy(
    cose_bytes: &[u8],
    payload: &[u8],
    policy: &CosePolicy,
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[u8]) -> Option<Vec<u8>>,
) -> Result<VerifiedDetachedCoseSign1, CoseError> {
    cose_verify1_detached_with_exact_algorithm(
        cose_bytes,
        payload,
        &[],
        policy,
        public_key_resolver,
    )
}

/// Verify COSE_Sign1 with a detached payload.
///
/// Authorize the exact COSE registration and protected kid together. A common
/// primitive does not make registrations such as ES256 and ESP256 interchangeable.
///
/// # Errors
/// Returns [`CoseError`] for invalid input, policy, trust resolution, key or signature.
pub fn cose_verify1_detached_with_policy_and_external_aad(
    cose_bytes: &[u8],
    payload: &[u8],
    external_aad: &[u8],
    policy: &CosePolicy,
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[u8]) -> Option<Vec<u8>>,
) -> Result<VerifiedDetachedCoseSign1, CoseError> {
    cose_verify1_detached_with_exact_algorithm(
        cose_bytes,
        payload,
        external_aad,
        policy,
        public_key_resolver,
    )
}

/// Verify COSE_Sign1 with a detached payload.
///
/// Authorize the exact COSE registration and protected kid together. A common
/// primitive does not make registrations such as ES256 and ESP256 interchangeable.
///
/// # Errors
/// Returns [`CoseError`] for invalid input, policy, trust resolution, key or signature.
pub fn cose_verify1_detached_with_exact_algorithm(
    cose_bytes: &[u8],
    payload: &[u8],
    external_aad: &[u8],
    policy: &CosePolicy,
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[u8]) -> Option<Vec<u8>>,
) -> Result<VerifiedDetachedCoseSign1, CoseError> {
    verify_detached_cose_sign1(
        CoseSign1DetachedVerifyInput::new(cose_bytes, payload, external_aad, policy),
        |algorithm, kid| resolved_key(public_key_resolver(algorithm, kid)),
    )
    .map_err(CoseFailure::into_native_error)
}

/// Verify an attached COSE_Sign1 with a bounded RFC 9360 certificate chain.
///
/// The resolver must validate trust, the exact registration and the leaf key
/// from the first certificate. This key-only callback owns that binding.
/// Unprotected chains require explicit policy approval and are outside the signature.
///
/// # Errors
/// Returns [`CoseError`] for invalid input, policy, trust resolution, key or signature.
pub fn cose_verify1_with_x5chain(
    cose_bytes: &[u8],
    policy: &CosePolicy,
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[Vec<u8>]) -> Option<Vec<u8>>,
) -> Result<VerifiedCoseSign1WithX5Chain, CoseError> {
    cose_verify1_with_x5chain_and_exact_algorithm(cose_bytes, policy, public_key_resolver)
}

/// Verify an attached COSE_Sign1 with a bounded RFC 9360 certificate chain.
///
/// The resolver must validate trust, the exact registration and the leaf key
/// from the first certificate. This key-only callback owns that binding.
/// Unprotected chains require explicit policy approval and are outside the signature.
///
/// # Errors
/// Returns [`CoseError`] for invalid input, policy, trust resolution, key or signature.
pub fn cose_verify1_with_x5chain_and_exact_algorithm(
    cose_bytes: &[u8],
    policy: &CosePolicy,
    public_key_resolver: impl FnOnce(CoseSignatureAlgorithm, &[Vec<u8>]) -> Option<Vec<u8>>,
) -> Result<VerifiedCoseSign1WithX5Chain, CoseError> {
    verify_cose_sign1_x5chain(cose_bytes, policy, public_key_resolver)
}
