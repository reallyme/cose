#![allow(missing_docs, clippy::unwrap_used)]
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

use coset::{CborSerializable, CoseSign1};
use reallyme_cose::{
    cose_key_from_private_bytes, cose_key_from_public_bytes, cose_sign1, cose_sign1_detached,
    cose_verify1, cose_verify1_detached, Algorithm, CoseError,
};
use zeroize::Zeroizing;

use crate::support::{
    gen_ed25519, gen_mldsa44, gen_mldsa65, gen_mldsa87, gen_p256, gen_p384, gen_p521,
    gen_secp256k1, sample_payload, TestKey,
};

type SigningCase = (&'static str, fn() -> TestKey, usize);

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn crypto_slh_dsa_variants_do_not_enable_cose_registrations() {
    // Crypto provider coverage does not assign a COSE registration or authorize
    // a key profile. Each unsupported suite must fail before provider execution.
    let algorithms = [
        Algorithm::SlhDsaSha2_128s,
        Algorithm::SlhDsaSha2_128f,
        Algorithm::SlhDsaSha2_192s,
        Algorithm::SlhDsaSha2_192f,
        Algorithm::SlhDsaSha2_256s,
        Algorithm::SlhDsaSha2_256f,
        Algorithm::SlhDsaShake128s,
        Algorithm::SlhDsaShake128f,
        Algorithm::SlhDsaShake192s,
        Algorithm::SlhDsaShake192f,
        Algorithm::SlhDsaShake256s,
        Algorithm::SlhDsaShake256f,
    ];
    let private_key = Zeroizing::new([1_u8; 64]);
    for algorithm in algorithms {
        assert_eq!(
            cose_sign1(algorithm, b"payload", &[], None),
            Err(CoseError::UnsupportedAlgorithm)
        );
        assert_eq!(
            cose_sign1_detached(algorithm, b"payload", &[], None),
            Err(CoseError::UnsupportedAlgorithm)
        );
        assert!(matches!(
            cose_key_from_public_bytes(algorithm, &[]),
            Err(CoseError::UnsupportedAlgorithm)
        ));
        assert!(matches!(
            cose_key_from_private_bytes(algorithm, &[], None),
            Err(CoseError::MissingPrivateKey)
        ));
        assert!(matches!(
            cose_key_from_private_bytes(algorithm, private_key.as_ref(), None),
            Err(CoseError::UnsupportedAlgorithm)
        ));
    }
}

#[test]
fn all_supported_signing_algorithms_roundtrip_attached_and_detached() {
    // Expected signature widths are the RFC 9053 / RFC 8032 fixed encodings:
    // Ed25519 = 64, ECDSA = 2 * coordinate width.
    let cases: [SigningCase; 8] = [
        ("Ed25519", gen_ed25519, 64),
        ("ES256", gen_p256, 64),
        ("ES384", gen_p384, 96),
        ("ES512", gen_p521, 132),
        ("ES256K", gen_secp256k1, 64),
        ("ML-DSA-44", gen_mldsa44, 2_420),
        ("ML-DSA-65", gen_mldsa65, 3_309),
        ("ML-DSA-87", gen_mldsa87, 4_627),
    ];

    for (label, make_key, expected_signature_len) in cases {
        let key = make_key();
        let kid = label.as_bytes();
        let payload = sample_payload();

        let attached = cose_sign1(key.alg, &payload, &key.private, Some(kid)).unwrap();
        let decoded = CoseSign1::from_slice(&attached).unwrap();
        assert_eq!(
            decoded.signature.len(),
            expected_signature_len,
            "signature width for {label}"
        );
        let attached_payload = cose_verify1(&attached, |_, requested_kid| {
            if requested_kid == kid {
                Some(key.public.clone())
            } else {
                None
            }
        })
        .unwrap();
        assert_eq!(
            attached_payload.as_slice(),
            payload.as_slice(),
            "attached COSE_Sign1 {label}"
        );

        let detached = cose_sign1_detached(key.alg, &payload, &key.private, Some(kid)).unwrap();
        cose_verify1_detached(&detached, &payload, |_, requested_kid| {
            if requested_kid == kid {
                Some(key.public.clone())
            } else {
                None
            }
        })
        .unwrap();
    }
}
