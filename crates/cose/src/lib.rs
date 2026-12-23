// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

//! COSE operations are defined by protobuf and generated with Buffa.

/// Use this re-export to keep the algorithm type identical to the COSE backend.
pub use reallyme_crypto::core::Algorithm;

pub mod algorithm;
pub use algorithm::CoseSignatureAlgorithm;
/// Typed COSE errors.
pub mod error;
pub use error::CoseError;

mod build_authentication_structure;
mod cbor_boundary;
mod encode_cbor;
mod failure;
#[cfg(test)]
mod failure_tests;
mod generated_contract;
#[cfg(all(feature = "wire", feature = "cose-crypto"))]
mod messages;
mod runtime;

#[cfg(feature = "cose-crypto")]
pub mod containers;
/// Explicit ISO/IEC 18013-5:2021 signature verification profile.
#[cfg(feature = "cose-crypto")]
pub mod iso18013;
pub mod limits;
#[cfg(feature = "cose-crypto")]
pub mod mac0;
mod zeroize_coset;
#[cfg(feature = "cose-crypto")]
pub use mac0::{
    cose_verify_mac0_detached, CoseMac0Error, CoseMac0ErrorReason, CoseMac0Limits,
    CoseMac0VerifyRequest, CoseMacAlgorithm, CoseMacKey, VerifiedDetachedCoseMac0,
};

#[cfg(feature = "cose-crypto")]
pub mod encrypt;
#[cfg(feature = "cose-crypto")]
pub use encrypt::{
    cose_decrypt_ml_kem, cose_decrypt_ml_kem_with_external_aad, cose_encrypt_ml_kem_direct,
    cose_encrypt_ml_kem_direct_with_external_aad, cose_encrypt_ml_kem_key_wrap,
    cose_encrypt_ml_kem_key_wrap_with_external_aad, CoseContentEncryptionAlgorithm,
    CoseMlKemAlgorithm, CoseMlKemDecryptRequest, CoseMlKemEncryptRequest, CoseMlKemMode,
    CoseMlKemProfile, DecryptedCoseEncrypt, REALLYME_COSE_ALG_ML_KEM_1024,
    REALLYME_COSE_ALG_ML_KEM_1024_A256KW, REALLYME_COSE_ALG_ML_KEM_512,
    REALLYME_COSE_ALG_ML_KEM_512_A128KW, REALLYME_COSE_ALG_ML_KEM_768,
    REALLYME_COSE_ALG_ML_KEM_768_A192KW, REALLYME_COSE_HEADER_EK,
};

pub mod sign1;
#[cfg(feature = "cose-crypto")]
pub use sign1::{
    cose_sign1, cose_sign1_detached, cose_sign1_detached_tagged, cose_sign1_detached_with_options,
    cose_sign1_detached_with_options_and_external_aad,
    cose_sign1_detached_with_signature_algorithm,
    cose_sign1_detached_with_signature_algorithm_and_external_aad, cose_sign1_detached_with_signer,
    cose_sign1_tagged, cose_sign1_with_options, cose_sign1_with_options_and_external_aad,
    cose_sign1_with_signature_algorithm, cose_sign1_with_signature_algorithm_and_external_aad,
    cose_sign1_with_signer, cose_verify1, cose_verify1_detached,
    cose_verify1_detached_with_exact_algorithm, cose_verify1_detached_with_metadata,
    cose_verify1_detached_with_policy, cose_verify1_detached_with_policy_and_external_aad,
    cose_verify1_with_exact_algorithm, cose_verify1_with_metadata, cose_verify1_with_policy,
    cose_verify1_with_policy_and_external_aad, cose_verify1_with_x5chain,
    cose_verify1_with_x5chain_and_exact_algorithm, CoseSign1EncodeOptions, CoseSigner,
    CoseSignerError, CoseType, VerifiedCoseSign1, VerifiedCoseSign1WithX5Chain,
    VerifiedDetachedCoseSign1, X5ChainHeaderPlacement, MAX_COSE_TYPE_TEXT_BYTES,
};

pub mod policy;
pub use policy::CosePolicy;

pub mod key;
pub use key::{
    cose_key_from_private_bytes, cose_key_from_public_bytes,
    cose_key_from_public_bytes_with_encoding, cose_key_from_signature_private_bytes,
    cose_key_from_signature_public_bytes, cose_key_from_signature_public_bytes_with_encoding,
    cose_key_from_slice, cose_key_signature_algorithm, cose_key_to_private_bytes,
    cose_key_to_public_bytes, cose_key_to_public_vec, cose_key_to_vec,
    derive_kid_from_cose_key_public, CoseEc2PointEncoding, CoseKey,
};

pub mod multikey;
pub use multikey::{cose_key_to_multikey, multikey_to_cose_key};

#[cfg(feature = "wire")]
mod operation_contract;

#[cfg(feature = "wire")]
pub mod api;
#[cfg(feature = "wire")]
pub mod wire;
