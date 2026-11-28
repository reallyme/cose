// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::header_profile_support::{check_sign1, envelope, headers, signed};
use super::support::{codec_parity, reason, success};
use crate::api::contract::{self as wire, __buffa::oneof::cose_operation_request::Operation};
use crate::containers::ContainerProfile;
use crate::{CoseError, CoseMac0Limits, CoseMac0VerifyRequest, CoseMacAlgorithm, CoseMacKey};
use zeroize::Zeroizing;

const EXTENSIONS: &[&[u8]] = &[
    b"\x18\x64\xd9\x00\x18\x41\x00",
    b"\x18\x64\xda\x00\x00\x00\x18\x41\x00",
    b"\x18\x64\xdb\x00\x00\x00\x00\x00\x00\x00\x18\x41\x00",
    b"\x18\x64\xfa\x3f\xc0\x00\x00",
    b"\x18\x64\xfb\x3f\xf8\x00\x00\x00\x00\x00\x00",
    b"\x18\x64\xfa\x7f\x80\x00\x00",
    b"\x18\x64\xfb\x80\x00\x00\x00\x00\x00\x00\x00",
    b"\x18\x64\xfa\x7f\xc0\x00\x01",
    b"\x18\x64\xfb\x7f\xf8\x00\x00\x00\x00\x00\x01",
];
const FULL_RANGE_LABELS: &[&[u8]] = &[
    b"\x1b\x80\x00\x00\x00\x00\x00\x00\x00\xf6",
    b"\x1b\xff\xff\xff\xff\xff\xff\xff\xff\xf6",
    b"\x3b\x80\x00\x00\x00\x00\x00\x00\x00\xf6",
    b"\x3b\xff\xff\xff\xff\xff\xff\xff\xff\xf6",
];

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[test]
fn iso_sign1_full_range_labels_and_understood_critical_algorithm_match_every_contract(
) -> Result<(), CoseError> {
    for extension in FULL_RANGE_LABELS
        .iter()
        .copied()
        .chain([b"\x02\x81\x01".as_slice()])
    {
        for protected in [true, false] {
            if !protected && extension == b"\x02\x81\x01" {
                continue;
            }
            let (protected, unprotected) = headers(extension, protected);
            let fixture = signed(&protected, &unprotected)?;
            for profile in [ContainerProfile::Iso2021, ContainerProfile::IsoEdition2Dis] {
                check_sign1(&fixture, &protected, profile)?;
            }
        }
    }
    Ok(())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[test]
fn iso_sign1_width_selection_preserves_authenticated_bytes_and_draft_rejections(
) -> Result<(), CoseError> {
    for extension in EXTENSIONS {
        for protected in [true, false] {
            let (protected, unprotected) = headers(extension, protected);
            let fixture = signed(&protected, &unprotected)?;
            check_sign1(&fixture, &protected, ContainerProfile::Iso2021)?;
            assert_eq!(
                check_sign1(&fixture, &protected, ContainerProfile::IsoEdition2Dis),
                Err(CoseError::NonCanonicalCbor)
            );
            // Changing the signed encoding, even to an equivalent preferred
            // value, must invalidate the signature instead of normalizing it.
            if protected.len() > 3 {
                let mut changed_protected = protected.clone();
                *changed_protected
                    .last_mut()
                    .ok_or(CoseError::InvalidFormat)? ^= 1;
                let signature_start = fixture
                    .encoded
                    .len()
                    .checked_sub(64)
                    .ok_or(CoseError::InvalidFormat)?;
                let changed = envelope(
                    &changed_protected,
                    &unprotected,
                    &fixture.encoded[signature_start..],
                )?;
                assert_eq!(
                    check_sign1(
                        &super::header_profile_support::SignatureFixture {
                            encoded: changed,
                            public: fixture.public
                        },
                        &changed_protected,
                        ContainerProfile::Iso2021,
                    )
                    .err()
                    .map(CoseError::reason),
                    Some(wire::CoseErrorReason::Sign1InvalidSignature)
                );
            }
        }
    }
    Ok(())
}

fn mac_request(encoded: Vec<u8>, profile: ContainerProfile) -> wire::CoseMac0VerifyRequest {
    let mut input = super::mac::input();
    input.encoded = encoded.into();
    input.detached_payload = b"payload".to_vec().into();
    input.external_aad = b"aad".to_vec().into();
    input.key = vec![0x11; 32].into();
    input.profile = wire::CoseContainerProfile::from(profile).into();
    input
}

fn mac(protected: &[u8], unprotected: &[u8], profile: ContainerProfile) -> Result<(), CoseError> {
    let structure = super::header_profile_support::encode(ciborium::value::Value::Array(vec![
        ciborium::value::Value::Text("MAC0".into()),
        ciborium::value::Value::Bytes(protected.to_vec()),
        ciborium::value::Value::Bytes(b"aad".to_vec()),
        ciborium::value::Value::Bytes(b"payload".to_vec()),
    ]))?;
    let key = reallyme_crypto::hmac::HmacKey::from_slice(&[0x11; 32])
        .map_err(|_| CoseError::InvalidKeyMaterial)?;
    let tag = reallyme_crypto::hmac::authenticate(
        reallyme_crypto::MacAlgorithm::HmacSha256,
        &key,
        &structure,
    )
    .map_err(|_| CoseError::Backend)?;
    let encoded = envelope(protected, unprotected, tag.as_bytes())?;
    let key = CoseMacKey::new(
        CoseMacAlgorithm::Hmac256_256,
        Zeroizing::new(vec![0x11; 32]),
    )?;
    let result = crate::cose_verify_mac0_detached(
        CoseMac0VerifyRequest {
            encoded: &encoded,
            detached_payload: b"payload",
            external_aad: b"aad",
            allowed_algorithms: &[CoseMacAlgorithm::Hmac256_256],
            limits: CoseMac0Limits::default(),
            profile,
        },
        &key,
    )?;
    assert_eq!(result.protected_header_bytes(), protected);
    let response = success(codec_parity(Operation::Mac0VerifyDetached(Box::new(
        mac_request(encoded, profile),
    )))?);
    let wire::__buffa::oneof::cose_operation_result::Result::Mac0VerifyDetached(output) = &response
    else {
        return Err(CoseError::InvalidFormat);
    };
    assert_eq!(output.protected_headers, protected);
    Ok(())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[test]
fn mac0_full_range_labels_and_profile_widths_match_native_protobuf_and_json(
) -> Result<(), CoseError> {
    for extension in FULL_RANGE_LABELS.iter().chain(EXTENSIONS) {
        for in_protected in [true, false] {
            let (mut protected, unprotected) = headers(extension, in_protected);
            protected[2] = 5;
            assert_eq!(
                mac(&protected, &unprotected, ContainerProfile::Iso2021),
                Ok(()),
                "ISO 2021 fixture protected={protected:02x?}, unprotected={unprotected:02x?}"
            );
            for profile in [ContainerProfile::IsoEdition2Dis, ContainerProfile::Rfc9360] {
                if EXTENSIONS.contains(extension) {
                    assert_eq!(
                        mac(&protected, &unprotected, profile),
                        Err(CoseError::NonCanonicalCbor)
                    );
                } else {
                    mac(&protected, &unprotected, profile)?;
                }
            }
        }
    }
    Ok(())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[test]
fn mac0_rejects_missing_and_unknown_profile_with_a_fixed_generated_reason() -> Result<(), CoseError>
{
    for profile in [0, i32::MAX, -1] {
        let mut input = super::mac::input();
        input.profile = profile.into();
        assert_eq!(
            reason(&codec_parity(Operation::Mac0VerifyDetached(Box::new(
                input
            )))?),
            wire::CoseErrorReason::CommonInvalidParameter
        );
    }
    Ok(())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[test]
fn mac0_response_decoding_enforces_the_request_profile_without_rewriting_metadata(
) -> Result<(), CoseError> {
    use buffa::Message;
    let protected = b"\xa2\x01\x05\x18\x64\xfa\x3f\xc0\0\0";
    let response = super::super::response_v2::from_result(Ok(super::support::result(
        wire::__buffa::oneof::cose_operation_result::Result::Mac0VerifyDetached(Box::new(
            wire::CoseMac0VerifyResult {
                algorithm: wire::CoseMacAlgorithm::Hmac256256.into(),
                protected_headers: protected.to_vec().into(),
                protected_kid: None,
            },
        )),
    )));
    let encoded = response.encode_to_vec();
    assert!(crate::wire::decode_operation_response(&encoded).is_ok());
    for profile in ContainerProfile::ALL {
        let mut input = super::mac::input();
        input.profile = wire::CoseContainerProfile::from(*profile).into();
        let request = super::support::request(Operation::Mac0VerifyDetached(Box::new(input)));
        let decoded = crate::wire::decode_operation_response_for_request(&request, &encoded);
        assert_eq!(decoded.is_ok(), *profile == ContainerProfile::Iso2021);
        if let Ok(decoded) = decoded {
            let wire::__buffa::oneof::cose_operation_result::Result::Mac0VerifyDetached(result) =
                &success(decoded)
            else {
                return Err(CoseError::InvalidFormat);
            };
            assert_eq!(result.protected_headers, protected);
        }
    }
    Ok(())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[test]
fn explicit_profiles_keep_duplicate_type_width_depth_and_critical_guards() -> Result<(), CoseError>
{
    let key = CoseMacKey::new(
        CoseMacAlgorithm::Hmac256_256,
        Zeroizing::new(vec![0x11; 32]),
    )?;
    for profile in ContainerProfile::ALL {
        for (protected, unprotected, expected) in [
            (
                b"\xa1\x18\x01\x05".as_slice(),
                b"\xa0".as_slice(),
                wire::CoseErrorReason::CommonNonCanonicalCbor,
            ),
            (
                b"\xa2\x01\x05\x01\x05".as_slice(),
                b"\xa0".as_slice(),
                wire::CoseErrorReason::CommonDuplicateMapLabel,
            ),
            (
                b"\xa1\x01\x05".as_slice(),
                b"\xa1\x02\x81\x01".as_slice(),
                wire::CoseErrorReason::Sign1UnprotectedHeaderNotAllowed,
            ),
            (
                b"\xa3\x01\x05\x02\x81\x18\x64\x18\x64\xf6".as_slice(),
                b"\xa0".as_slice(),
                wire::CoseErrorReason::Sign1UnsupportedCriticalHeader,
            ),
            (
                b"\xa1\x01\x05".as_slice(),
                b"\xa1\x04\xf9\x00\x14".as_slice(),
                wire::CoseErrorReason::CommonInvalidFormat,
            ),
        ] {
            let encoded = envelope(protected, unprotected, &[0; 32])?;
            let result = crate::cose_verify_mac0_detached(
                CoseMac0VerifyRequest {
                    encoded: &encoded,
                    detached_payload: b"payload",
                    external_aad: b"aad",
                    allowed_algorithms: &[CoseMacAlgorithm::Hmac256_256],
                    limits: CoseMac0Limits::default(),
                    profile: *profile,
                },
                &key,
            );
            assert_eq!(result.err().map(CoseError::reason), Some(expected));
            assert_eq!(
                reason(&codec_parity(Operation::Mac0VerifyDetached(Box::new(
                    mac_request(encoded, *profile),
                )))?),
                expected
            );
        }
        let mut extension = vec![0x18, 0x64];
        extension.extend(core::iter::repeat_n(0x81, 40));
        extension.push(0);
        let (mut protected, unprotected) = headers(&extension, true);
        protected[2] = 5;
        assert_eq!(
            mac(&protected, &unprotected, *profile),
            Err(CoseError::ResourceLimitExceeded)
        );
    }
    Ok(())
}
