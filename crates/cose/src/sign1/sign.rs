// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::algorithm::CoseSignatureAlgorithm;
use crate::sign1::cose_type::CoseTypeExt;
use coset::{CoseSign1, ProtectedHeader};
use reallyme_crypto::core::Algorithm;

use crate::failure::CoseFailure;
use crate::{
    encode_cbor::{encode_cbor_value, encode_protected_header},
    CoseError,
};

use super::build_sig_structure::build_sig_structure;
use super::convert_signature::cose_signature_from_backend;
use super::create_headers::{build_protected_header, build_unprotected_header, sign_payload};
use super::decode::SensitiveCoseSign1;
use crate::limits::{validate_cose_sign1_bytes_with_limit, validate_detached_payload_with_limit};
use zeroize::Zeroizing;

use super::provider::CoseSigner;
use super::types::CoseSign1CreateInput;
use super::x5chain::{encode_unprotected_header, validate_x5chain};

#[must_use]
pub(crate) struct CoseSign1CreateOutput {
    cose_sign1: Zeroizing<Vec<u8>>,
}

impl CoseSign1CreateOutput {
    pub(crate) fn into_zeroizing(self) -> Zeroizing<Vec<u8>> {
        self.cose_sign1
    }
}

pub(super) fn encode_signing_protected(
    protected: &ProtectedHeader,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    let encoded = encode_protected_header(protected)?;
    Ok(encoded)
}

#[derive(Clone, Copy)]
enum Sign1PayloadMode {
    Attached,
    Detached,
}

/// Closed compatibility view generated from the protobuf selector.
pub use crate::generated_contract::X5ChainHeaderPlacement;

pub use super::encode_options::CoseSign1EncodeOptions;

include!("../generated_contract/sign1_create.rs");

pub(crate) fn create_cose_sign1(
    input: CoseSign1CreateInput<'_>,
) -> Result<CoseSign1CreateOutput, CoseFailure> {
    create_cose_sign1_impl(input, Sign1PayloadMode::Attached)
        .map(|cose_sign1| CoseSign1CreateOutput { cose_sign1 })
        .map_err(CoseFailure::from)
}

pub(crate) fn create_detached_cose_sign1(
    input: CoseSign1CreateInput<'_>,
) -> Result<CoseSign1CreateOutput, CoseFailure> {
    create_cose_sign1_impl(input, Sign1PayloadMode::Detached)
        .map(|cose_sign1| CoseSign1CreateOutput { cose_sign1 })
        .map_err(CoseFailure::from)
}

fn create_cose_sign1_impl(
    input: CoseSign1CreateInput<'_>,
    payload_mode: Sign1PayloadMode,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    let (mut cose, message) = prepare(
        input.cose_algorithm,
        input.payload,
        input.kid,
        input.external_aad,
        &input.options,
    )?;
    cose.inner_mut().signature = sign_payload(input.algorithm, input.signing_source, &message)?;
    cose.inner_mut().payload = match payload_mode {
        Sign1PayloadMode::Attached => Some(input.payload.to_vec()),
        Sign1PayloadMode::Detached => None,
    };
    encode_cose_sign1(core::mem::take(cose.inner_mut()), input.options)
}

pub(crate) fn prepare(
    algorithm: CoseSignatureAlgorithm,
    payload: &[u8],
    kid: Option<&[u8]>,
    external_aad: &[u8],
    options: &CoseSign1EncodeOptions,
) -> Result<(SensitiveCoseSign1, Zeroizing<Vec<u8>>), CoseError> {
    crate::limits::check_sign1_limit(options.max_cose_sign1_bytes())?;
    validate_detached_payload_with_limit(payload, options.max_payload_bytes())?;
    validate_detached_payload_with_limit(external_aad, options.max_external_aad_bytes())?;
    validate_x5chain(options.x5chain_der())?;
    if let Some(cose_type) = options.protected_type() {
        cose_type.validate()?;
    }
    if kid.is_some_and(<[u8]>::is_empty) {
        return Err(CoseError::InvalidFormat);
    }
    if kid.is_some_and(|kid| kid.len() > options.max_cose_sign1_bytes()) {
        return Err(CoseError::ResourceLimitExceeded);
    }
    // Keep identifiers under a wipe owner even when a provider rejects signing.
    let cose = SensitiveCoseSign1::new(CoseSign1 {
        protected: build_protected_header(
            algorithm,
            kid,
            options.protected_type(),
            options.x5chain_der(),
            options.x5chain_header_placement(),
        )?,
        unprotected: build_unprotected_header(
            options.x5chain_der(),
            options.x5chain_header_placement(),
        ),
        ..Default::default()
    });
    let protected = encode_signing_protected(&cose.inner().protected)?;
    Ok((
        cose,
        build_sig_structure(&protected, external_aad, payload)?,
    ))
}

pub(crate) fn finish_external(
    mut cose: SensitiveCoseSign1,
    algorithm: CoseSignatureAlgorithm,
    attached_payload: Option<&[u8]>,
    message: &[u8],
    public_key: &[u8],
    signature: &[u8],
    options: CoseSign1EncodeOptions,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    let algorithm = algorithm.crypto_algorithm()?;
    let normalized_der;
    let verified_signature = if algorithm == Algorithm::P256 {
        // Normalize external P-256 DER signatures to canonical low-S so Rust,
        // WASM, and FFI lanes emit byte-identical non-malleable envelopes.
        normalized_der = Zeroizing::new(
            reallyme_crypto::operations::signature::normalize_p256_ecdsa_der_low_s(signature)
                .map_err(|_| CoseError::InvalidSignatureEncoding)?,
        );
        normalized_der.as_slice()
    } else {
        signature
    };
    // Own the converted signature before invoking the verifier so error paths wipe it.
    cose.inner_mut().signature =
        cose_signature_from_backend(algorithm, verified_signature.to_vec())?;
    reallyme_crypto::dispatch::verify(algorithm, public_key, message, verified_signature)
        .map_err(crate::error::signature_error_from_algorithm_error)?;
    cose.inner_mut().payload = attached_payload.map(<[u8]>::to_vec);
    encode_cose_sign1(core::mem::take(cose.inner_mut()), options)
}

fn encode_cose_sign1(
    cose: CoseSign1,
    options: CoseSign1EncodeOptions,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    let mut cose = SensitiveCoseSign1::new(cose);
    let mut protected = encode_protected_header(&cose.inner().protected)?;
    // Coset's consuming conversion serializes protected headers into ordinary
    // temporary buffers. Move fields directly into our recursive wipe owner.
    let mut value = ciborium::value::Value::Array(vec![
        ciborium::value::Value::Bytes(core::mem::take(&mut *protected)),
        encode_unprotected_header(&mut cose.inner_mut().unprotected)?,
        cose.inner_mut()
            .payload
            .take()
            .map_or(ciborium::value::Value::Null, ciborium::value::Value::Bytes),
        ciborium::value::Value::Bytes(core::mem::take(&mut cose.inner_mut().signature)),
    ]);
    if options.tag() {
        value = ciborium::value::Value::Tag(18, Box::new(value));
    }
    let encoded = encode_cbor_value(value)?;

    validate_cose_sign1_bytes_with_limit(&encoded, options.max_cose_sign1_bytes())?;
    Ok(encoded)
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
#[path = "encode_tests.rs"]
mod encode_tests;

impl zeroize::ZeroizeOnDrop for CoseSign1EncodeOptions {}
