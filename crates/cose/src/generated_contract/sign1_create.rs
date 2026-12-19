// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

/// Create COSE_Sign1 with an attached payload and a signing primitive.
///
/// # Errors
/// Returns [`CoseError`] for invalid inputs, signing failures or encoding limits.
pub fn cose_sign1(
    alg: Algorithm,
    payload: &[u8],
    private_key: &[u8],
    kid: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    create_cose_sign1(CoseSign1CreateInput::new(
        alg,
        payload,
        private_key,
        kid,
        &[],
        CoseSign1EncodeOptions::default(),
    )?)
    .map(CoseSign1CreateOutput::into_zeroizing)
    .map_err(CoseFailure::into_native_error)
}

/// Create COSE_Sign1 with an attached payload and an exact COSE registration.
///
/// # Errors
/// Returns [`CoseError`] for invalid inputs, signing failures or encoding limits.
pub fn cose_sign1_with_signature_algorithm(
    algorithm: CoseSignatureAlgorithm,
    payload: &[u8],
    private_key: &[u8],
    kid: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    create_cose_sign1(CoseSign1CreateInput::with_signature_algorithm(
        algorithm,
        payload,
        private_key,
        kid,
        &[],
        CoseSign1EncodeOptions::default(),
    )?)
    .map(CoseSign1CreateOutput::into_zeroizing)
    .map_err(CoseFailure::into_native_error)
}

/// Create COSE_Sign1 with an attached payload and an exact COSE registration.
///
/// # Errors
/// Returns [`CoseError`] for invalid inputs, signing failures or encoding limits.
pub fn cose_sign1_with_signature_algorithm_and_external_aad(
    algorithm: CoseSignatureAlgorithm,
    payload: &[u8],
    private_key: &[u8],
    kid: Option<&[u8]>,
    external_aad: &[u8],
    options: CoseSign1EncodeOptions,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    create_cose_sign1(CoseSign1CreateInput::with_signature_algorithm(
        algorithm,
        payload,
        private_key,
        kid,
        external_aad,
        options,
    )?)
    .map(CoseSign1CreateOutput::into_zeroizing)
    .map_err(CoseFailure::into_native_error)
}

/// Create tagged COSE_Sign1 with an attached payload and a signing primitive.
///
/// # Errors
/// Returns [`CoseError`] for invalid inputs, signing failures or encoding limits.
pub fn cose_sign1_tagged(
    alg: Algorithm,
    payload: &[u8],
    private_key: &[u8],
    kid: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    create_cose_sign1(CoseSign1CreateInput::new(
        alg,
        payload,
        private_key,
        kid,
        &[],
        CoseSign1EncodeOptions::tagged(),
    )?)
    .map(CoseSign1CreateOutput::into_zeroizing)
    .map_err(CoseFailure::into_native_error)
}

/// Create COSE_Sign1 with an attached payload and a signing primitive.
///
/// # Errors
/// Returns [`CoseError`] for invalid inputs, signing failures or encoding limits.
pub fn cose_sign1_with_options(
    alg: Algorithm,
    payload: &[u8],
    private_key: &[u8],
    kid: Option<&[u8]>,
    options: CoseSign1EncodeOptions,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    create_cose_sign1(CoseSign1CreateInput::new(
        alg,
        payload,
        private_key,
        kid,
        &[],
        options,
    )?)
    .map(CoseSign1CreateOutput::into_zeroizing)
    .map_err(CoseFailure::into_native_error)
}

/// Create COSE_Sign1 with an attached payload and a signing primitive.
///
/// # Errors
/// Returns [`CoseError`] for invalid inputs, signing failures or encoding limits.
pub fn cose_sign1_with_options_and_external_aad(
    alg: Algorithm,
    payload: &[u8],
    private_key: &[u8],
    kid: Option<&[u8]>,
    external_aad: &[u8],
    options: CoseSign1EncodeOptions,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    create_cose_sign1(CoseSign1CreateInput::new(
        alg,
        payload,
        private_key,
        kid,
        external_aad,
        options,
    )?)
    .map(CoseSign1CreateOutput::into_zeroizing)
    .map_err(CoseFailure::into_native_error)
}

/// Create COSE_Sign1 with an attached payload and a provider-owned key.
///
/// # Errors
/// Returns [`CoseError`] for invalid inputs, signing failures or encoding limits.
pub fn cose_sign1_with_signer(
    signer: &dyn CoseSigner,
    payload: &[u8],
    kid: Option<&[u8]>,
    external_aad: &[u8],
    options: CoseSign1EncodeOptions,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    create_cose_sign1(CoseSign1CreateInput::with_signer(
        signer,
        payload,
        kid,
        external_aad,
        options,
    )?)
    .map(CoseSign1CreateOutput::into_zeroizing)
    .map_err(CoseFailure::into_native_error)
}

/// Create COSE_Sign1 with a detached payload and a signing primitive.
///
/// # Errors
/// Returns [`CoseError`] for invalid inputs, signing failures or encoding limits.
pub fn cose_sign1_detached(
    alg: Algorithm,
    payload: &[u8],
    private_key: &[u8],
    kid: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    create_detached_cose_sign1(CoseSign1CreateInput::new(
        alg,
        payload,
        private_key,
        kid,
        &[],
        CoseSign1EncodeOptions::default(),
    )?)
    .map(CoseSign1CreateOutput::into_zeroizing)
    .map_err(CoseFailure::into_native_error)
}

/// Create COSE_Sign1 with a detached payload and an exact COSE registration.
///
/// # Errors
/// Returns [`CoseError`] for invalid inputs, signing failures or encoding limits.
pub fn cose_sign1_detached_with_signature_algorithm(
    algorithm: CoseSignatureAlgorithm,
    payload: &[u8],
    private_key: &[u8],
    kid: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    create_detached_cose_sign1(CoseSign1CreateInput::with_signature_algorithm(
        algorithm,
        payload,
        private_key,
        kid,
        &[],
        CoseSign1EncodeOptions::default(),
    )?)
    .map(CoseSign1CreateOutput::into_zeroizing)
    .map_err(CoseFailure::into_native_error)
}

/// Create COSE_Sign1 with a detached payload and an exact COSE registration.
///
/// # Errors
/// Returns [`CoseError`] for invalid inputs, signing failures or encoding limits.
pub fn cose_sign1_detached_with_signature_algorithm_and_external_aad(
    algorithm: CoseSignatureAlgorithm,
    payload: &[u8],
    private_key: &[u8],
    kid: Option<&[u8]>,
    external_aad: &[u8],
    options: CoseSign1EncodeOptions,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    create_detached_cose_sign1(CoseSign1CreateInput::with_signature_algorithm(
        algorithm,
        payload,
        private_key,
        kid,
        external_aad,
        options,
    )?)
    .map(CoseSign1CreateOutput::into_zeroizing)
    .map_err(CoseFailure::into_native_error)
}

/// Create tagged COSE_Sign1 with a detached payload and a signing primitive.
///
/// # Errors
/// Returns [`CoseError`] for invalid inputs, signing failures or encoding limits.
pub fn cose_sign1_detached_tagged(
    alg: Algorithm,
    payload: &[u8],
    private_key: &[u8],
    kid: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    create_detached_cose_sign1(CoseSign1CreateInput::new(
        alg,
        payload,
        private_key,
        kid,
        &[],
        CoseSign1EncodeOptions::tagged(),
    )?)
    .map(CoseSign1CreateOutput::into_zeroizing)
    .map_err(CoseFailure::into_native_error)
}

/// Create COSE_Sign1 with a detached payload and a signing primitive.
///
/// # Errors
/// Returns [`CoseError`] for invalid inputs, signing failures or encoding limits.
pub fn cose_sign1_detached_with_options(
    alg: Algorithm,
    payload: &[u8],
    private_key: &[u8],
    kid: Option<&[u8]>,
    options: CoseSign1EncodeOptions,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    create_detached_cose_sign1(CoseSign1CreateInput::new(
        alg,
        payload,
        private_key,
        kid,
        &[],
        options,
    )?)
    .map(CoseSign1CreateOutput::into_zeroizing)
    .map_err(CoseFailure::into_native_error)
}

/// Create COSE_Sign1 with a detached payload and a signing primitive.
///
/// # Errors
/// Returns [`CoseError`] for invalid inputs, signing failures or encoding limits.
pub fn cose_sign1_detached_with_options_and_external_aad(
    alg: Algorithm,
    payload: &[u8],
    private_key: &[u8],
    kid: Option<&[u8]>,
    external_aad: &[u8],
    options: CoseSign1EncodeOptions,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    create_detached_cose_sign1(CoseSign1CreateInput::new(
        alg,
        payload,
        private_key,
        kid,
        external_aad,
        options,
    )?)
    .map(CoseSign1CreateOutput::into_zeroizing)
    .map_err(CoseFailure::into_native_error)
}

/// Create COSE_Sign1 with a detached payload and a provider-owned key.
///
/// # Errors
/// Returns [`CoseError`] for invalid inputs, signing failures or encoding limits.
pub fn cose_sign1_detached_with_signer(
    signer: &dyn CoseSigner,
    payload: &[u8],
    kid: Option<&[u8]>,
    external_aad: &[u8],
    options: CoseSign1EncodeOptions,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    create_detached_cose_sign1(CoseSign1CreateInput::with_signer(
        signer,
        payload,
        kid,
        external_aad,
        options,
    )?)
    .map(CoseSign1CreateOutput::into_zeroizing)
    .map_err(CoseFailure::into_native_error)
}
