// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used)]

use crate::sign1::{self, Bytes, VerificationChecks, MAX_AAD, MAX_KID};
use crate::suite::Suite;
use buffa::{Message, MessageField};
use reallyme_cose::api::contract::{
    cose_operation_request::Operation, cose_operation_result::Result as Branch, CoseContentMode,
    CoseOperationRequest, CoseOperationResult, CoseSign1FinishExternalRequest, CoseSign1Options,
    CoseSign1PrepareExternalRequest, CoseX5ChainHeaderPlacement,
};
use reallyme_cose::{api::contract::CoseErrorReason as Reason, CoseError};
use reallyme_crypto::{core::Algorithm, dispatch};
use std::cell::Cell;
use zeroize::Zeroizing;

const STRICT: VerificationChecks = VerificationChecks {
    require_untagged: true,
    require_low_s: true,
};

fn fixture(name: &str) -> Vec<u8> {
    let value = include_str!("../../../vectors/mobile-es256.txt")
        .lines()
        .filter_map(|line| line.split_once('='))
        .find_map(|(key, value)| (key == name).then_some(value))
        .unwrap();
    hex::decode(value).unwrap()
}

#[test]
fn split_signing_matches_vector_and_rejects_a_signature_from_another_message() {
    let key = fixture("public_key");
    let kid = fixture("kid");
    let payload = fixture("payload");
    let signature = fixture("high_s_signature_der");
    let prepare = |message: &[u8]| CoseSign1PrepareExternalRequest {
        algorithm: Suite::ES256.registration().into(),
        mode: CoseContentMode::Attached.into(),
        payload: message.to_vec().into(),
        kid: kid.clone().into(),
        options: MessageField::some(CoseSign1Options {
            x5chain_header_placement: CoseX5ChainHeaderPlacement::Protected.into(),
            tag: false,
            max_cose_sign1_bytes: 0,
            x5chain: MessageField::default(),
            protected_type: MessageField::default(),
            limits: MessageField::default(),
        }),
        external_aad: Default::default(),
    };
    let finish = |message: &[u8]| {
        Operation::Sign1FinishExternal(Box::new(CoseSign1FinishExternalRequest {
            prepared: MessageField::some(prepare(message)),
            signature: signature.clone().into(),
            public_key: key.clone().into(),
        }))
    };
    let request = |operation| {
        Zeroizing::new(
            CoseOperationRequest {
                operation: Some(operation),
            }
            .encode_to_vec(),
        )
    };
    let encoded = request(Operation::Sign1PrepareExternal(Box::new(prepare(&payload))));
    let message = crate::external::run(&encoded, STRICT).unwrap();
    let result = CoseOperationResult::decode_from_slice(&message).unwrap();
    assert!(matches!(
        result.result.as_ref(),
        Some(Branch::Sign1PrepareExternal(value))
            if value.signature_structure.as_slice() == fixture("sig_structure")
    ));
    let envelope = crate::external::run(&request(finish(&payload)), STRICT).unwrap();
    let result = CoseOperationResult::decode_from_slice(&envelope).unwrap();
    assert!(matches!(
        result.result.as_ref(),
        Some(Branch::Sign1FinishExternal(value))
            if value.cose_sign1.as_slice() == fixture("envelope")
    ));
    assert_eq!(
        crate::external::run(&request(finish(b"substituted")), STRICT).unwrap_err(),
        CoseError::InvalidSignature
    );
    let duplicate = [encoded.as_slice(), encoded.as_slice()].concat();
    for malformed in [&duplicate[..], &encoded[..encoded.len() - 1], &[0x08, 1]] {
        assert_eq!(
            crate::external::run(malformed, STRICT).unwrap_err(),
            CoseError::from(Reason::CommonMalformedProtobuf)
        );
    }
    assert_eq!(
        crate::external::run(&[], STRICT).unwrap_err(),
        CoseError::from(Reason::CommonInvalidParameter)
    );
    assert_eq!(
        crate::external::run(&vec![0; crate::external::MESSAGE_LIMIT + 1], STRICT).unwrap_err(),
        CoseError::ResourceLimitExceeded
    );
    let signed = sign1::sign(
        Suite::ES256,
        Bytes {
            content: b"substituted",
            aad: &[],
            public_key: &key,
            kid: &kid,
        },
        false,
        |_| Ok(Zeroizing::new(signature)),
    );
    assert_eq!(signed.unwrap_err(), CoseError::InvalidSignature);
}

#[test]
fn fixed_signature_matches_the_existing_es256_vector_byte_for_byte() {
    let public_key = fixture("public_key");
    let kid = fixture("kid");
    let payload = fixture("payload");
    let reference = fixture("envelope");
    let calls = Cell::new(0);
    for tag in [false, true] {
        let received = sign1::sign(
            Suite::ES256,
            Bytes {
                content: &payload,
                aad: &[],
                public_key: &public_key,
                kid: &kid,
            },
            tag,
            |message| {
                calls.set(calls.get() + 1);
                assert_eq!(message, fixture("sig_structure"));
                Ok(Zeroizing::new(fixture("signature_der")))
            },
        )
        .unwrap();
        if tag {
            assert_eq!(received.first(), Some(&0xd2));
            assert_eq!(received[1..], reference);
        } else {
            assert_eq!(*received, reference);
        }
        assert_eq!(
            *sign1::verify(
                Suite::ES256,
                Bytes {
                    content: &received,
                    aad: &[],
                    public_key: &public_key,
                    kid: &kid
                },
                VerificationChecks {
                    require_untagged: !tag,
                    ..STRICT
                }
            )
            .unwrap(),
            payload
        );
    }
    assert_eq!(calls.get(), 2);
}

#[test]
fn rejects_tampered_envelopes_wrong_aad_wrong_kid_and_legacy_headers() {
    let public_key = fixture("public_key");
    let kid = fixture("kid");
    let envelope = fixture("envelope");
    let verify = |content, aad, kid| {
        sign1::verify(
            Suite::ES256,
            Bytes {
                content,
                aad,
                public_key: &public_key,
                kid,
            },
            STRICT,
        )
    };
    assert_eq!(
        verify(&envelope, b"other", &kid).unwrap_err(),
        CoseError::InvalidSignature
    );
    assert_eq!(
        verify(&envelope, &[], b"other").unwrap_err().reason(),
        Reason::Sign1KidKeyMismatch
    );
    let mut tampered = envelope.clone();
    tampered[50] ^= 1;
    assert_eq!(
        verify(&tampered, &[], &kid).unwrap_err(),
        CoseError::InvalidSignature
    );

    // This is the prior Liveness layout: protected alg, unprotected kid.
    let legacy = hex::decode("8443a10126a104410140584000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000").unwrap();
    assert_eq!(
        verify(&legacy, &[], &kid).unwrap_err(),
        CoseError::UnprotectedHeaderNotAllowed
    );
}

#[test]
fn verification_enforces_tag_and_low_s_independently() {
    let public_key = fixture("public_key");
    let kid = fixture("kid");
    let high_s = fixture("high_s_envelope");
    let mut tagged = vec![0xd2];
    tagged.extend_from_slice(&high_s);
    let verify = |content, policy| {
        sign1::verify(
            Suite::ES256,
            Bytes {
                content,
                aad: &[],
                public_key: &public_key,
                kid: &kid,
            },
            policy,
        )
    };
    assert_eq!(
        verify(&high_s, STRICT).unwrap_err(),
        CoseError::InvalidSignature
    );
    assert_eq!(
        verify(&tagged, STRICT).unwrap_err(),
        CoseError::InvalidFormat
    );
    assert_eq!(
        verify(
            &tagged,
            VerificationChecks {
                require_untagged: false,
                ..STRICT
            }
        )
        .unwrap_err(),
        CoseError::InvalidSignature
    );
    assert_eq!(
        *verify(
            &high_s,
            VerificationChecks {
                require_low_s: false,
                ..STRICT
            }
        )
        .unwrap(),
        fixture("payload")
    );
    assert_eq!(
        *verify(
            &tagged,
            VerificationChecks {
                require_untagged: false,
                require_low_s: false
            }
        )
        .unwrap(),
        fixture("payload")
    );
}

#[test]
fn high_s_callback_produces_the_same_wire_bytes_as_low_s() {
    let payload = fixture("payload");
    let public_key = fixture("public_key");
    let kid = fixture("kid");
    let high = fixture("high_s_signature_der");
    assert_eq!(
        *sign1::normalize_der(&high).unwrap(),
        fixture("signature_der")
    );
    assert_eq!(
        sign1::normalize_der(&[0x30, 0x00]).unwrap_err(),
        CoseError::InvalidSignatureEncoding
    );
    let sealed = sign1::sign(
        Suite::ES256,
        Bytes {
            content: &payload,
            aad: &[],
            public_key: &public_key,
            kid: &kid,
        },
        false,
        |_| Ok(Zeroizing::new(high)),
    )
    .unwrap();
    assert_eq!(*sealed, fixture("envelope"));
}

#[test]
fn signer_output_and_key_are_verified_before_emitting_an_envelope() {
    let public_key = fixture("public_key");
    let kid = fixture("kid");
    let payload = fixture("payload");
    let make = || Bytes {
        content: &payload,
        aad: &[],
        public_key: &public_key,
        kid: &kid,
    };
    let result = sign1::sign(Suite::ES256, make(), false, |_| {
        Err(CoseError::ProviderUnavailable)
    });
    assert_eq!(result.unwrap_err(), CoseError::ProviderUnavailable);
    let result = sign1::sign(Suite::ES256, make(), false, |_| {
        Ok(Zeroizing::new(vec![0; 73]))
    });
    assert_eq!(result.unwrap_err(), CoseError::InvalidSignatureEncoding);
    let (_, private) = dispatch::generate_keypair(Algorithm::P256).unwrap();
    let result = sign1::sign(Suite::ES256, make(), false, |message| {
        Ok(Zeroizing::new(
            dispatch::sign(Algorithm::P256, &private, message).unwrap(),
        ))
    });
    assert_eq!(result.unwrap_err(), CoseError::InvalidSignature);
}

#[test]
fn payload_kid_and_aad_limits_are_checked_before_calling_the_signer() {
    let public_key = fixture("public_key");
    let kid = [5; MAX_KID + 1];
    let payload = vec![0; sign1::max_payload(Suite::ES256).unwrap() + 1];
    let aad = vec![0; MAX_AAD + 1];
    for bytes in [
        Bytes {
            content: &payload,
            aad: &[],
            public_key: &public_key,
            kid: &kid[..1],
        },
        Bytes {
            content: &[],
            aad: &aad,
            public_key: &public_key,
            kid: &kid[..1],
        },
        Bytes {
            content: &[],
            aad: &[],
            public_key: &public_key,
            kid: &kid,
        },
    ] {
        let called = Cell::new(false);
        let result = sign1::sign(Suite::ES256, bytes, false, |_| {
            called.set(true);
            Err(CoseError::ProviderUnavailable)
        });
        assert_eq!(result.unwrap_err(), CoseError::ResourceLimitExceeded);
        assert!(!called.get());
    }
}

#[test]
fn largest_mobile_payload_and_aad_round_trip_under_the_envelope_limit() {
    let public_key = fixture("public_key");
    let private = Zeroizing::new([7; 32]);
    let payload = Zeroizing::new(vec![3; sign1::max_payload(Suite::ES256).unwrap()]);
    let aad = Zeroizing::new(vec![4; MAX_AAD]);
    let kid = [5; MAX_KID];
    let sealed = sign1::sign(
        Suite::ES256,
        Bytes {
            content: &payload,
            aad: &aad,
            public_key: &public_key,
            kid: &kid,
        },
        true,
        |message| {
            Ok(Zeroizing::new(
                dispatch::sign(Algorithm::P256, &*private, message).unwrap(),
            ))
        },
    )
    .unwrap();
    assert!(sealed.len() <= sign1::sign_capacity(Suite::ES256, payload.len()).unwrap());
    let verified = sign1::verify(
        Suite::ES256,
        Bytes {
            content: &sealed,
            aad: &aad,
            public_key: &public_key,
            kid: &kid,
        },
        VerificationChecks {
            require_untagged: false,
            ..STRICT
        },
    )
    .unwrap();
    assert_eq!(*verified, *payload);
}

#[test]
fn es256_kid_matches_a_canonical_public_cose_key() {
    let public_key = fixture("public_key");
    assert_eq!(
        *Suite::ES256.derive_kid(&public_key).unwrap(),
        fixture("derived_kid")
    );
    let mut not_on_curve = [0; 65];
    not_on_curve[0] = 4;
    assert_eq!(
        Suite::ES256.derive_kid(&not_on_curve).unwrap_err(),
        CoseError::InvalidKeyMaterial
    );
    assert_eq!(
        Suite::ES256.derive_kid(&public_key[..64]).unwrap_err(),
        CoseError::InvalidKeyMaterial
    );
}

#[test]
fn all_ml_dsa_suites_sign_verify_and_derive_key_ids() {
    use buffa::Enumeration;
    use reallyme_cose::api::contract::CoseSignatureAlgorithm as Registration;

    let payload = b"mobile ML-DSA payload";
    let aad = b"enrolled purpose";
    for (registration, primitive) in [
        (Registration::MlDsa44, Algorithm::MlDsa44),
        (Registration::MlDsa65, Algorithm::MlDsa65),
        (Registration::MlDsa87, Algorithm::MlDsa87),
    ] {
        let suite = Suite::from_wire(registration.to_i32()).unwrap();
        let (public, secret) = dispatch::generate_keypair(primitive).unwrap();
        let kid = suite.derive_kid(&public).unwrap();
        assert_eq!(kid.len(), 32);
        let make = |content, aad| Bytes {
            content,
            aad,
            public_key: &public,
            kid: &kid,
        };
        let sealed = sign1::sign(suite, make(payload, aad), false, |message| {
            Ok(Zeroizing::new(
                dispatch::sign(primitive, &secret, message).unwrap(),
            ))
        })
        .unwrap();
        assert_eq!(
            *sign1::verify(suite, make(&sealed, aad), STRICT).unwrap(),
            payload
        );
        assert_eq!(
            sign1::verify(suite, make(&sealed, b"wrong"), STRICT).unwrap_err(),
            CoseError::InvalidSignature
        );
        let truncated = sign1::sign(suite, make(payload, aad), false, |_| {
            Ok(Zeroizing::new(vec![0; suite.wire_signature_bytes - 1]))
        });
        assert_eq!(truncated.unwrap_err(), CoseError::InvalidSignatureEncoding);
        assert_eq!(
            suite.derive_kid(&public[..public.len() - 1]).unwrap_err(),
            CoseError::InvalidKeyMaterial
        );
        assert_eq!(
            sign1::sign_capacity(suite, sign1::max_payload(suite).unwrap()).unwrap(),
            crate::sign1::MAX_ENVELOPE
        );
    }
}

#[test]
fn only_a_public_signature_key_releases_a_registration() {
    use crate::inspect_public_key::{registration, MAX_ENCODED_KEY};
    use buffa::Enumeration;
    use reallyme_cose::{
        api::contract::CoseSignatureAlgorithm as Registration,
        cose_key_from_signature_private_bytes, cose_key_from_signature_public_bytes,
        cose_key_to_vec, CoseSignatureAlgorithm,
    };

    let (public, secret) = dispatch::generate_keypair(Algorithm::P256).unwrap();
    let signature = CoseSignatureAlgorithm::Es256;
    let key = cose_key_from_signature_public_bytes(signature, &public).unwrap();
    let encoded = cose_key_to_vec(&key).unwrap();
    assert_eq!(
        registration(&encoded).unwrap(),
        usize::try_from(Registration::Es256.to_i32()).unwrap()
    );
    let private = cose_key_from_signature_private_bytes(signature, &secret, Some(&public)).unwrap();
    let encoded_private = cose_key_to_vec(&private).unwrap();
    assert_eq!(
        registration(&encoded_private).unwrap_err().reason(),
        Reason::KeyInvalidKeyMaterial
    );
    let mut duplicate = encoded.to_vec();
    duplicate[0] += 1;
    duplicate.extend_from_slice(&[1, 2]);
    assert!(registration(&duplicate).is_err());
    let mut signing_only = encoded.to_vec();
    signing_only[0] += 1;
    signing_only.extend_from_slice(&[4, 0x81, 1]);
    assert!(registration(&signing_only).is_err());
    assert!(registration(&[0; MAX_ENCODED_KEY + 1]).is_err());
    assert!(registration(&[]).is_err());
}

#[test]
fn external_verify_preserves_authoritative_cose_errors_before_profile_checks() {
    use buffa::{Message, MessageField};
    use reallyme_cose::api::contract::{
        cose_operation_request::Operation, CoseOperationRequest, CoseSign1VerifyProfileRequest,
        CoseSign1VerifyRequest, CoseSignatureAlgorithm as Registration,
    };

    let public_key = fixture("public_key");
    let kid = fixture("kid");
    let make_verify = |cose_sign1: Vec<u8>| {
        CoseOperationRequest {
            operation: Some(Operation::Sign1VerifyExternal(Box::new(
                CoseSign1VerifyProfileRequest {
                    request: MessageField::some(CoseSign1VerifyRequest {
                        cose_sign1: cose_sign1.into(),
                        public_key: public_key.clone().into(),
                        expected_kid: kid.clone().into(),
                        public_key_algorithm: Registration::Es256.into(),
                        require_kid: true,
                        allowed_algorithms: vec![Registration::Es256.into()].into(),
                        external_aad: Default::default(),
                        max_cose_sign1_bytes: 0,
                        max_detached_payload_bytes: 0,
                        require_tagged_sign1: false,
                        expected_type: Default::default(),
                    }),
                    capability: Default::default(),
                    policy: Default::default(),
                    detached: false,
                    detached_payload: Default::default(),
                    allow_unprotected_x5chain: false,
                },
            ))),
        }
        .encode_to_vec()
    };

    // Wrong CBOR tag (99) wrapping a valid envelope must report UnexpectedCborTag, not InvalidFormat.
    let mut wrong_tag = vec![0xd8, 99];
    wrong_tag.extend_from_slice(&fixture("envelope"));
    assert_eq!(
        crate::external::run(
            &make_verify(wrong_tag),
            VerificationChecks {
                require_untagged: true,
                require_low_s: true,
            }
        )
        .unwrap_err(),
        CoseError::UnexpectedCborTag
    );

    // A 2-entry CBOR map must report InvalidFormat, not InvalidSignatureEncoding.
    let map = vec![0xa2, 0x01, 0x02, 0x03, 0x04];
    assert_eq!(
        crate::external::run(
            &make_verify(map),
            VerificationChecks {
                require_untagged: false,
                require_low_s: true,
            }
        )
        .unwrap_err(),
        CoseError::InvalidFormat
    );
}
