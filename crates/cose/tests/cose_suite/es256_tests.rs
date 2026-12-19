#![allow(missing_docs, clippy::expect_used, clippy::unwrap_used)]
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_cose::{
    cose_key_from_public_bytes, cose_key_from_signature_private_bytes,
    cose_key_from_signature_public_bytes, cose_key_from_slice, cose_key_signature_algorithm,
    cose_key_to_public_bytes, cose_key_to_vec, cose_sign1_detached_with_signature_algorithm,
    cose_sign1_with_signature_algorithm, cose_sign1_with_signature_algorithm_and_external_aad,
    cose_verify1_detached_with_exact_algorithm, cose_verify1_with_exact_algorithm,
    cose_verify1_with_policy, cose_verify1_with_x5chain, derive_kid_from_cose_key_public,
    Algorithm, CoseError, CosePolicy, CoseSign1EncodeOptions, CoseSignatureAlgorithm,
    X5ChainHeaderPlacement,
};

use super::support::{gen_p256, test_kid};

// WebAuthn Level 3 §6.5.1.1 publishes this canonical EC2/P-256/ES256
// credentialPublicKey. Keeping the external bytes literal prevents the test
// from sharing this crate's encoder and accidentally validating itself.
const WEBAUTHN_ES256_COSE_KEY: [u8; 77] = [
    0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, 0x65, 0xed, 0xa5, 0xa1, 0x25, 0x77,
    0xc2, 0xba, 0xe8, 0x29, 0x43, 0x7f, 0xe3, 0x38, 0x70, 0x1a, 0x10, 0xaa, 0xa3, 0x75, 0xe1, 0xbb,
    0x5b, 0x5d, 0xe1, 0x08, 0xde, 0x43, 0x9c, 0x08, 0x55, 0x1d, 0x22, 0x58, 0x20, 0x1e, 0x52, 0xed,
    0x75, 0x70, 0x11, 0x63, 0xf7, 0xf9, 0xe4, 0x0d, 0xdf, 0x9f, 0x34, 0x1b, 0x3d, 0xc9, 0xba, 0x86,
    0x0a, 0xf7, 0xe0, 0xca, 0x7c, 0xa7, 0xe9, 0xee, 0xcd, 0x00, 0x84, 0xd1, 0x9c,
];

#[test]
fn exact_resolver_does_not_reuse_an_es256_key_for_esp256() {
    let key = gen_p256();
    let policy = CosePolicy::new();
    for (algorithm, should_verify) in [
        (CoseSignatureAlgorithm::Es256, true),
        (CoseSignatureAlgorithm::Esp256, false),
    ] {
        let signed = cose_sign1_with_signature_algorithm(algorithm, b"payload", &key.private, None)
            .expect("fixture must sign");
        let result = cose_verify1_with_exact_algorithm(&signed, &[], &policy, |requested, _| {
            (requested == CoseSignatureAlgorithm::Es256).then(|| key.public.clone())
        });
        if should_verify {
            assert!(result.is_ok(), "ES256 key registration must verify");
        } else {
            assert!(matches!(result, Err(CoseError::KeyNotResolved)));
        }
    }
}

#[test]
fn detached_exact_resolver_keeps_registrations_separate_for_the_same_kid() -> Result<(), CoseError>
{
    let (es256_public, es256_private) =
        reallyme_crypto::dispatch::generate_keypair(Algorithm::P256)
            .map_err(|_| CoseError::InvalidKeyMaterial)?;
    let (esp256_public, esp256_private) =
        reallyme_crypto::dispatch::generate_keypair(Algorithm::P256)
            .map_err(|_| CoseError::InvalidKeyMaterial)?;
    let payload = b"detached payload";
    let kid = test_kid();
    let policy = CosePolicy::default();

    for (registration, other, private, other_public) in [
        (
            CoseSignatureAlgorithm::Es256,
            CoseSignatureAlgorithm::Esp256,
            es256_private.as_slice(),
            &esp256_public,
        ),
        (
            CoseSignatureAlgorithm::Esp256,
            CoseSignatureAlgorithm::Es256,
            esp256_private.as_slice(),
            &es256_public,
        ),
    ] {
        let signed = cose_sign1_detached_with_signature_algorithm(
            registration,
            payload,
            private,
            Some(kid),
        )?;
        let result = cose_verify1_detached_with_exact_algorithm(
            &signed,
            payload,
            &[],
            &policy,
            |requested, requested_kid| {
                assert_eq!(requested_kid, kid);
                match requested {
                    CoseSignatureAlgorithm::Es256 => Some(es256_public.clone()),
                    CoseSignatureAlgorithm::Esp256 => Some(esp256_public.clone()),
                    _ => None,
                }
            },
        )?;
        assert_eq!(result.cose_algorithm, registration);
        assert_eq!(result.alg, Algorithm::P256);
        assert_eq!(result.kid.as_slice(), kid);

        let result = cose_verify1_detached_with_exact_algorithm(
            &signed,
            payload,
            &[],
            &policy,
            |requested, requested_kid| {
                assert_eq!(requested_kid, kid);
                (requested == other).then(|| other_public.clone())
            },
        );
        assert!(matches!(result, Err(CoseError::KeyNotResolved)));
    }
    Ok(())
}

#[test]
fn webauthn_es256_credential_public_key_parses_and_preserves_registration() {
    let key = cose_key_from_slice(&WEBAUTHN_ES256_COSE_KEY)
        .expect("published WebAuthn ES256 key must parse");

    assert_eq!(
        cose_key_signature_algorithm(&key).expect("algorithm inspection must succeed"),
        Some(CoseSignatureAlgorithm::Es256),
    );
    assert_eq!(
        cose_key_to_vec(&key)
            .expect("validated key must re-encode")
            .as_slice(),
        WEBAUTHN_ES256_COSE_KEY,
    );

    let public_key = cose_key_to_public_bytes(&key).expect("public point must extract");
    assert_eq!(public_key.len(), 33);
    assert_eq!(public_key.first(), Some(&0x02));
    assert_eq!(public_key.get(1..), Some(&WEBAUTHN_ES256_COSE_KEY[10..42]));
}

#[test]
fn exact_es256_constructors_preserve_public_and_private_key_binding() {
    let keypair = gen_p256();
    let public =
        cose_key_from_signature_public_bytes(CoseSignatureAlgorithm::Es256, &keypair.public)
            .expect("ES256 public key must construct");
    let private = cose_key_from_signature_private_bytes(
        CoseSignatureAlgorithm::Es256,
        &keypair.private,
        Some(&keypair.public),
    )
    .expect("ES256 private key must construct");

    for key in [&public, &private] {
        assert_eq!(
            cose_key_signature_algorithm(key).expect("algorithm inspection must succeed"),
            Some(CoseSignatureAlgorithm::Es256),
        );
        assert_eq!(
            cose_key_to_public_bytes(key).expect("public point must extract"),
            keypair.public,
        );
    }
    assert_eq!(
        derive_kid_from_cose_key_public(&public).expect("public kid must derive"),
        derive_kid_from_cose_key_public(&private).expect("private kid must derive"),
    );
}

#[test]
fn legacy_p256_constructor_remains_esp256_and_kids_are_registration_bound() {
    let keypair = gen_p256();
    let es256 =
        cose_key_from_signature_public_bytes(CoseSignatureAlgorithm::Es256, &keypair.public)
            .expect("ES256 key must construct");
    let esp256 = cose_key_from_public_bytes(Algorithm::P256, &keypair.public)
        .expect("legacy P-256 key must construct");

    assert_eq!(
        cose_key_signature_algorithm(&esp256).expect("algorithm inspection must succeed"),
        Some(CoseSignatureAlgorithm::Esp256),
    );
    assert_ne!(
        derive_kid_from_cose_key_public(&es256).expect("ES256 kid must derive"),
        derive_kid_from_cose_key_public(&esp256).expect("ESP256 kid must derive"),
    );
}

#[test]
fn es256_rejects_wrong_key_type_and_curve() {
    let mut wrong_key_type = WEBAUTHN_ES256_COSE_KEY;
    wrong_key_type[2] = 0x01;
    assert_eq!(
        cose_key_from_slice(&wrong_key_type).err(),
        Some(CoseError::UnsupportedAlgorithm),
    );

    let mut wrong_curve = WEBAUTHN_ES256_COSE_KEY;
    wrong_curve[6] = 0x02;
    assert_eq!(
        cose_key_from_slice(&wrong_curve).err(),
        Some(CoseError::UnsupportedAlgorithm),
    );
}

#[test]
fn es256_sign1_roundtrip_reports_exact_registration_and_policy_distinguishes_it() {
    let keypair = gen_p256();
    let cose = cose_sign1_with_signature_algorithm(
        CoseSignatureAlgorithm::Es256,
        b"payload",
        &keypair.private,
        Some(test_kid()),
    )
    .expect("ES256 COSE_Sign1 must sign");
    let policy = CosePolicy::new()
        .allow_cose_algorithm(CoseSignatureAlgorithm::Es256)
        .expect("bounded test policy");

    let verified = cose_verify1_with_policy(&cose, &policy, |algorithm, kid| {
        (algorithm == CoseSignatureAlgorithm::Es256 && kid == test_kid())
            .then(|| keypair.public.clone())
    })
    .expect("ES256 COSE_Sign1 must verify");
    assert_eq!(verified.alg, Algorithm::P256);
    assert_eq!(verified.cose_algorithm, CoseSignatureAlgorithm::Es256);

    let incompatible_policy = CosePolicy::new()
        .allow_cose_algorithm(CoseSignatureAlgorithm::Esp256)
        .expect("bounded test policy");
    assert_eq!(
        cose_verify1_with_policy(&cose, &incompatible_policy, |_, _| {
            Some(keypair.public.clone())
        })
        .err(),
        Some(CoseError::UnsupportedAlgorithm),
    );
}

#[test]
fn full_sign1_allowlist_requires_the_exact_p256_registration_at_every_position(
) -> Result<(), CoseError> {
    const ALLOWLIST_LIMIT: usize = 32;

    let key = gen_p256();
    let payload = b"allowlist boundary";
    let kid = test_kid();
    for (registration, other) in [
        (
            CoseSignatureAlgorithm::Es256,
            CoseSignatureAlgorithm::Esp256,
        ),
        (
            CoseSignatureAlgorithm::Esp256,
            CoseSignatureAlgorithm::Es256,
        ),
    ] {
        let attached =
            cose_sign1_with_signature_algorithm(registration, payload, &key.private, Some(kid))?;
        let detached = cose_sign1_detached_with_signature_algorithm(
            registration,
            payload,
            &key.private,
            Some(kid),
        )?;

        for position in 0..ALLOWLIST_LIMIT {
            for entry in [other, registration] {
                let mut allowlist = [CoseSignatureAlgorithm::Ed25519; ALLOWLIST_LIMIT];
                allowlist[position] = entry;
                let builder = CosePolicy::new().with_allowed_cose_algorithms(allowlist)?;
                let policy = CosePolicy::from_contract(builder.contract().clone())?;
                let accepted = entry == registration;
                let expected = if accepted {
                    Ok(registration)
                } else {
                    Err(CoseError::UnsupportedAlgorithm)
                };

                let mut attached_called = false;
                let attached_result = cose_verify1_with_exact_algorithm(
                    &attached,
                    &[],
                    &policy,
                    |requested, protected_kid| {
                        attached_called = true;
                        assert_eq!(requested, registration);
                        assert_eq!(protected_kid, kid);
                        Some(key.public.clone())
                    },
                );
                let mut detached_called = false;
                let detached_result = cose_verify1_detached_with_exact_algorithm(
                    &detached,
                    payload,
                    &[],
                    &policy,
                    |requested, protected_kid| {
                        detached_called = true;
                        assert_eq!(requested, registration);
                        assert_eq!(protected_kid, kid);
                        Some(key.public.clone())
                    },
                );
                assert_eq!(
                    attached_result.map(|verified| verified.cose_algorithm),
                    expected
                );
                assert_eq!(
                    detached_result.map(|verified| verified.cose_algorithm),
                    expected
                );
                assert_eq!(attached_called, accepted);
                assert_eq!(detached_called, accepted);
            }
        }
    }
    Ok(())
}

#[test]
fn x5chain_verification_is_explicit_bounded_and_preserves_exact_es256() {
    const LEAF_CERTIFICATE_DER: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x01];
    const OTHER_CERTIFICATE_DER: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x02];

    let keypair = gen_p256();
    let cose = cose_sign1_with_signature_algorithm_and_external_aad(
        CoseSignatureAlgorithm::Es256,
        b"payload",
        &keypair.private,
        None,
        &[],
        CoseSign1EncodeOptions::new().with_x5chain_der(vec![LEAF_CERTIFICATE_DER.to_vec()]),
    )
    .expect("ES256 x5chain COSE_Sign1 must sign");
    let policy = CosePolicy::new()
        .allow_cose_algorithm(CoseSignatureAlgorithm::Es256)
        .expect("bounded test policy");

    let parsed: ciborium::value::Value =
        ciborium::de::from_reader(cose.as_slice()).expect("signed COSE must decode");
    let entries = parsed
        .as_array()
        .expect("signed COSE_Sign1 must be an array");
    let protected_bytes = entries
        .first()
        .and_then(ciborium::value::Value::as_bytes)
        .expect("protected header must be a byte string");
    let protected: ciborium::value::Value =
        ciborium::de::from_reader(protected_bytes.as_slice()).expect("protected CBOR must decode");
    assert!(matches!(
        protected,
        ciborium::value::Value::Map(ref fields) if fields.iter().any(|(key, value)|
            matches!(key, ciborium::value::Value::Integer(label) if i64::try_from(*label) == Ok(33))
                && matches!(value, ciborium::value::Value::Bytes(bytes) if bytes == LEAF_CERTIFICATE_DER))
    ));
    assert!(
        matches!(entries.get(1), Some(ciborium::value::Value::Map(fields)) if fields.is_empty())
    );

    assert_eq!(
        cose_verify1_with_policy(&cose, &policy, |_, _| Some(keypair.public.clone())).err(),
        Some(CoseError::InvalidFormat),
    );
    let expected_certificates = vec![LEAF_CERTIFICATE_DER.to_vec()];
    let verified = cose_verify1_with_x5chain(&cose, &policy, |algorithm, certificates| {
        (algorithm == CoseSignatureAlgorithm::Es256
            && certificates == expected_certificates.as_slice())
        .then(|| keypair.public.clone())
    })
    .expect("explicit x5chain profile must verify");
    assert_eq!(verified.payload.as_slice(), b"payload");
    assert_eq!(verified.cose_algorithm, CoseSignatureAlgorithm::Es256);
    assert_eq!(*verified.x5chain_der, expected_certificates);
    assert_eq!(
        verified.x5chain_header_placement,
        X5ChainHeaderPlacement::Protected
    );

    let mut tampered = cose.to_vec();
    let certificate_offset = tampered
        .windows(LEAF_CERTIFICATE_DER.len())
        .position(|window| window == LEAF_CERTIFICATE_DER)
        .expect("signed certificate must occur in the COSE object");
    let last_certificate_byte = certificate_offset
        .checked_add(
            LEAF_CERTIFICATE_DER
                .len()
                .checked_sub(1)
                .expect("fixed certificate cannot be empty"),
        )
        .expect("fixed certificate position must fit");
    tampered[last_certificate_byte] ^= 1;
    assert_eq!(
        cose_verify1_with_x5chain(&tampered, &policy, |_, _| Some(keypair.public.clone())).err(),
        Some(CoseError::InvalidSignature),
    );

    let unprotected_chain = cose_sign1_with_signature_algorithm_and_external_aad(
        CoseSignatureAlgorithm::Es256,
        b"payload",
        &keypair.private,
        None,
        &[],
        CoseSign1EncodeOptions::new()
            .with_x5chain_der(vec![LEAF_CERTIFICATE_DER.to_vec()])
            .with_x5chain_header_placement(X5ChainHeaderPlacement::Unprotected),
    )
    .expect("unprotected x5chain COSE_Sign1 must sign");
    let mut resolver_called = false;
    assert_eq!(
        cose_verify1_with_x5chain(&unprotected_chain, &policy, |_, _| {
            resolver_called = true;
            Some(keypair.public.clone())
        })
        .err(),
        Some(CoseError::UnprotectedHeaderNotAllowed),
    );
    assert!(
        !resolver_called,
        "placement must be rejected before trust resolution"
    );
    let unprotected_policy = policy.clone().with_allow_unprotected_x5chain(true);
    let verified = cose_verify1_with_x5chain(
        &unprotected_chain,
        &unprotected_policy,
        |algorithm, certificates| {
            (algorithm == CoseSignatureAlgorithm::Es256
                && certificates == expected_certificates.as_slice())
            .then(|| keypair.public.clone())
        },
    )
    .expect("RFC 9360 unprotected x5chain must verify when explicitly enabled");
    assert_eq!(*verified.x5chain_der, expected_certificates);
    assert_eq!(
        verified.x5chain_header_placement,
        X5ChainHeaderPlacement::Unprotected
    );

    for (encoded, placement_policy) in [
        (cose.as_slice(), &policy),
        (unprotected_chain.as_slice(), &unprotected_policy),
    ] {
        let mut trust_called = false;
        let rejected = reallyme_cose::cose_verify1_with_x5chain_and_exact_algorithm(
            encoded,
            placement_policy,
            |algorithm, certificates| {
                trust_called = true;
                assert_eq!(algorithm, CoseSignatureAlgorithm::Es256);
                assert_eq!(certificates, expected_certificates.as_slice());
                None
            },
        );
        assert!(trust_called);
        assert_eq!(rejected.err(), Some(CoseError::KeyNotResolved));
    }

    // A third party can add an unprotected path to a message signed without
    // one. The default policy must not attribute that path to the signer.
    let without_chain = cose_sign1_with_signature_algorithm(
        CoseSignatureAlgorithm::Es256,
        b"payload",
        &keypair.private,
        None,
    )
    .expect("ES256 COSE_Sign1 must sign");
    let mut injected: ciborium::value::Value =
        ciborium::de::from_reader(without_chain.as_slice()).expect("signed COSE must decode");
    *injected
        .as_array_mut()
        .and_then(|fields| fields.get_mut(1))
        .expect("unprotected header must exist") = ciborium::value::Value::Map(vec![(
        ciborium::value::Value::Integer(33_i64.into()),
        ciborium::value::Value::Bytes(LEAF_CERTIFICATE_DER.to_vec()),
    )]);
    let mut injected_bytes = Vec::new();
    ciborium::ser::into_writer(&injected, &mut injected_bytes).expect("test COSE must encode");
    assert_eq!(
        cose_verify1_with_x5chain(&injected_bytes, &policy, |_, _| {
            Some(keypair.public.clone())
        })
        .err(),
        Some(CoseError::UnprotectedHeaderNotAllowed),
    );
    assert_eq!(
        cose_verify1_with_x5chain(&without_chain, &unprotected_policy, |_, _| {
            Some(keypair.public.clone())
        })
        .err(),
        Some(CoseError::InvalidFormat),
    );

    let mut duplicate_chain: ciborium::value::Value =
        ciborium::de::from_reader(cose.as_slice()).expect("signed COSE must decode");
    let unprotected_entries = duplicate_chain
        .as_array_mut()
        .and_then(|fields| fields.get_mut(1))
        .expect("unprotected header must exist");
    *unprotected_entries = ciborium::value::Value::Map(vec![(
        ciborium::value::Value::Integer(33_i64.into()),
        ciborium::value::Value::Bytes(OTHER_CERTIFICATE_DER.to_vec()),
    )]);
    let mut duplicate_bytes = Vec::new();
    ciborium::ser::into_writer(&duplicate_chain, &mut duplicate_bytes)
        .expect("test COSE must encode");
    // Allow either placement so the trust boundary is tested independently of placement policy.
    let mut duplicate_trust_called = false;
    let rejected = reallyme_cose::cose_verify1_with_x5chain_and_exact_algorithm(
        &duplicate_bytes,
        &unprotected_policy,
        |_, _| {
            duplicate_trust_called = true;
            Some(keypair.public.clone())
        },
    );
    assert_eq!(rejected.err(), Some(CoseError::DuplicateMapLabel));
    assert!(!duplicate_trust_called);
}

#[test]
fn parsed_ec2_key_rejects_modified_y_with_unchanged_parity() {
    let mut malformed = WEBAUTHN_ES256_COSE_KEY;
    // Change a high Y byte, retaining X and Y parity. Compression used to
    // discard this corruption and validate the original point instead.
    malformed[45] ^= 0x01;
    assert!(matches!(
        cose_key_from_slice(&malformed),
        Err(CoseError::InvalidKeyMaterial)
    ));
}

#[test]
fn policy_allowlist_replaces_primitive_expansion_when_narrowed_to_exact_es256() {
    let keypair = gen_p256();
    let es256 = cose_sign1_with_signature_algorithm(
        CoseSignatureAlgorithm::Es256,
        b"payload",
        &keypair.private,
        None,
    )
    .expect("ES256 must sign");
    let esp256 = cose_sign1_with_signature_algorithm(
        CoseSignatureAlgorithm::Esp256,
        b"payload",
        &keypair.private,
        None,
    )
    .expect("ESP256 must sign");

    let broad = CosePolicy::new()
        .allow_algorithm(Algorithm::P256)
        .expect("P-256 primitive allowlist must fit");
    assert!(cose_verify1_with_policy(&es256, &broad, |_, _| Some(keypair.public.clone())).is_ok());
    assert!(cose_verify1_with_policy(&esp256, &broad, |_, _| Some(keypair.public.clone())).is_ok());

    let narrowed = broad
        .with_allowed_cose_algorithms([CoseSignatureAlgorithm::Es256])
        .expect("exact replacement must fit");
    assert!(
        cose_verify1_with_policy(&es256, &narrowed, |_, _| Some(keypair.public.clone())).is_ok()
    );
    assert_eq!(
        cose_verify1_with_policy(&esp256, &narrowed, |_, _| Some(keypair.public.clone())).err(),
        Some(CoseError::UnsupportedAlgorithm)
    );
}
