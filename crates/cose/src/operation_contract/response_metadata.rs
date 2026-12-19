// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::api::contract::CoseMlKemProfile;
use crate::sign1::cose_type::CoseTypeExt;
use crate::wire::{
    CoseContentEncryptionAlgorithm, CoseKemAlgorithm, CoseMlKemDecryptResult, CoseMlKemMode,
    CoseSignatureAlgorithm,
};
use buffa::EnumValue;

// Published legacy selectors remain valid metadata for older callers.
#[allow(deprecated)]
fn signature_algorithm_is_valid(value: EnumValue<CoseSignatureAlgorithm>) -> bool {
    matches!(
        value.as_known(),
        Some(
            CoseSignatureAlgorithm::Ed25519
                | CoseSignatureAlgorithm::EcdsaP256Sha256
                | CoseSignatureAlgorithm::Es256
                | CoseSignatureAlgorithm::Esp256
                | CoseSignatureAlgorithm::EcdsaP384Sha384
                | CoseSignatureAlgorithm::Esp384
                | CoseSignatureAlgorithm::EcdsaP521Sha512
                | CoseSignatureAlgorithm::Esp512
                | CoseSignatureAlgorithm::EcdsaSecp256k1Sha256
                | CoseSignatureAlgorithm::MlDsa44
                | CoseSignatureAlgorithm::MlDsa65
                | CoseSignatureAlgorithm::MlDsa87
        )
    )
}

pub(super) fn sign1_metadata_is_valid(result: &crate::wire::CoseSign1VerifyResult) -> bool {
    if let Some(cose_type) = result.protected_type.as_option() {
        if !cose_type
            .value
            .as_ref()
            .is_some_and(|value| value.validate().is_ok())
        {
            return false;
        }
    }
    if !signature_algorithm_is_valid(result.algorithm) {
        return false;
    }
    let Some(compatibility) = result.algorithm.as_known() else {
        return false;
    };
    if result.exact_signature_algorithm == CoseSignatureAlgorithm::Unspecified {
        return result.exact_signature_algorithm.to_i32() == 0;
    }
    let Some(exact) = result.exact_signature_algorithm.as_known() else {
        return false;
    };
    signature_algorithm_is_valid(result.algorithm)
        && exact_signature_algorithm_is_valid(exact)
        && signature_algorithms_share_primitive(compatibility, exact)
}

pub(super) const fn exact_signature_algorithm_is_valid(algorithm: CoseSignatureAlgorithm) -> bool {
    matches!(
        algorithm,
        CoseSignatureAlgorithm::Ed25519
            | CoseSignatureAlgorithm::Es256
            | CoseSignatureAlgorithm::Esp256
            | CoseSignatureAlgorithm::Esp384
            | CoseSignatureAlgorithm::Esp512
            | CoseSignatureAlgorithm::EcdsaSecp256k1Sha256
            | CoseSignatureAlgorithm::MlDsa44
            | CoseSignatureAlgorithm::MlDsa65
            | CoseSignatureAlgorithm::MlDsa87
    )
}

// Published legacy selectors remain valid metadata for older callers.
#[allow(deprecated)]
const fn signature_algorithms_share_primitive(
    compatibility: CoseSignatureAlgorithm,
    exact: CoseSignatureAlgorithm,
) -> bool {
    matches!(
        (compatibility, exact),
        (
            CoseSignatureAlgorithm::Ed25519,
            CoseSignatureAlgorithm::Ed25519,
        ) | (
            CoseSignatureAlgorithm::EcdsaP256Sha256
                | CoseSignatureAlgorithm::Es256
                | CoseSignatureAlgorithm::Esp256,
            CoseSignatureAlgorithm::Es256 | CoseSignatureAlgorithm::Esp256,
        ) | (
            CoseSignatureAlgorithm::EcdsaP384Sha384 | CoseSignatureAlgorithm::Esp384,
            CoseSignatureAlgorithm::Esp384,
        ) | (
            CoseSignatureAlgorithm::EcdsaP521Sha512 | CoseSignatureAlgorithm::Esp512,
            CoseSignatureAlgorithm::Esp512,
        ) | (
            CoseSignatureAlgorithm::EcdsaSecp256k1Sha256,
            CoseSignatureAlgorithm::EcdsaSecp256k1Sha256,
        ) | (
            CoseSignatureAlgorithm::MlDsa44,
            CoseSignatureAlgorithm::MlDsa44,
        ) | (
            CoseSignatureAlgorithm::MlDsa65,
            CoseSignatureAlgorithm::MlDsa65,
        ) | (
            CoseSignatureAlgorithm::MlDsa87,
            CoseSignatureAlgorithm::MlDsa87,
        )
    )
}

pub(super) fn decrypt_metadata_is_valid(result: &CoseMlKemDecryptResult) -> bool {
    matches!(
        result.content_algorithm.as_known(),
        Some(
            CoseContentEncryptionAlgorithm::Aes128Gcm
                | CoseContentEncryptionAlgorithm::Aes192Gcm
                | CoseContentEncryptionAlgorithm::Aes256Gcm
        )
    ) && matches!(
        result.kem_algorithm.as_known(),
        Some(CoseKemAlgorithm::MlKem512 | CoseKemAlgorithm::MlKem768 | CoseKemAlgorithm::MlKem1024)
    ) && matches!(
        result.mode.as_known(),
        Some(CoseMlKemMode::Direct | CoseMlKemMode::KeyWrap)
    ) && result.profile.as_known() == Some(CoseMlKemProfile::ReallyMeV1)
        && result.recipient_kid.len() == 32
}

pub(super) fn sign1_verify_external_is_valid(value: &crate::wire::CoseSign1X5ChainResult) -> bool {
    value
        .verified
        .as_option()
        .is_some_and(sign1_metadata_is_valid)
        && match value.placement.as_known() {
            Some(crate::wire::CoseX5ChainHeaderPlacement::Unspecified) => {
                value.x5chain.as_option().is_none()
            }
            Some(_) => value
                .x5chain
                .as_option()
                .is_some_and(|chain| !chain.certificates_der.is_empty()),
            None => false,
        }
}

pub(super) fn key_bytes_result_is_valid(message: &crate::wire::CoseKeyBytesResult) -> bool {
    if message.key_bytes.is_empty() {
        return false;
    }
    if message.signature_algorithm != CoseSignatureAlgorithm::Unspecified {
        message
            .signature_algorithm
            .as_known()
            .is_some_and(exact_signature_algorithm_is_valid)
    } else {
        message.signature_algorithm.to_i32() == 0
    }
}

pub(super) fn contract_info_is_valid(value: &crate::api::contract::CoseContractInfoResult) -> bool {
    value.constants.len() == crate::generated_contract::CONSTANTS.len()
        && value
            .constants
            .iter()
            .zip(crate::generated_contract::CONSTANTS)
            .all(|(entry, (constant, number))| {
                entry.constant == *constant && entry.value == *number
            })
}
