#![allow(missing_docs, clippy::expect_used, clippy::panic, clippy::unwrap_used)]
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_cose::{
    cose_decrypt_ml_kem_with_external_aad, cose_key_from_private_bytes, cose_key_from_public_bytes,
    cose_key_from_signature_public_bytes, cose_key_from_slice, cose_key_signature_algorithm,
    cose_key_to_multikey, cose_key_to_public_bytes, cose_key_to_vec, cose_verify1,
    cose_verify1_detached, cose_verify1_with_policy_and_external_aad,
    cose_verify1_with_x5chain_and_exact_algorithm, derive_kid_from_cose_key_public,
    multikey_to_cose_key, Algorithm, CoseContentEncryptionAlgorithm, CoseError, CoseMlKemAlgorithm,
    CoseMlKemDecryptRequest, CoseMlKemMode, CosePolicy, CoseSignatureAlgorithm, CoseType,
};
use serde::Deserialize;
use zeroize::Zeroizing;

const COSE_SIGN1_VECTORS: &str = include_str!("../../../../vectors/cose-sign1.json");
const COSE_KEY_VECTORS: &str = include_str!("../../../../vectors/cose-key.json");
const COSE_KEY_NEGATIVE_VECTORS: &str = include_str!("../../../../vectors/cose-key-negative.json");
const COSE_PQ_SIGN1_VECTORS: &str = include_str!("../../../../vectors/cose-sign1-pq.json");
const COSE_PQ_KEY_VECTORS: &str = include_str!("../../../../vectors/cose-key-pq.json");
const COSE_ML_KEM_ENCRYPT_VECTORS: &str =
    include_str!("../../../../vectors/cose-encrypt-ml-kem.json");
const VECTOR_MANIFEST: &str = include_str!("../../../../vectors/manifest.json");

#[derive(Debug, Deserialize)]
struct Manifest {
    suites: Vec<ManifestSuite>,
}

#[derive(Debug, Deserialize)]
struct ManifestSuite {
    id: String,
    case_count: usize,
}

#[derive(Debug, Deserialize)]
struct NegativeCoseKeySuite {
    cases: Vec<serde_json::Value>,
}

#[test]
fn manifest_case_counts_match_suites() {
    let manifest: Manifest = serde_json::from_str(VECTOR_MANIFEST).expect("manifest must parse");
    let sign1: CoseSign1Suite =
        serde_json::from_str(COSE_SIGN1_VECTORS).expect("COSE_Sign1 vectors must parse");
    let key: CoseKeySuite =
        serde_json::from_str(COSE_KEY_VECTORS).expect("COSE_Key vectors must parse");
    let negative_key: NegativeCoseKeySuite = serde_json::from_str(COSE_KEY_NEGATIVE_VECTORS)
        .expect("negative COSE_Key vectors must parse");
    let pq_sign1: CoseSign1Suite =
        serde_json::from_str(COSE_PQ_SIGN1_VECTORS).expect("PQ COSE_Sign1 vectors must parse");
    let pq_key: CoseKeySuite =
        serde_json::from_str(COSE_PQ_KEY_VECTORS).expect("PQ COSE_Key vectors must parse");
    let encrypt: CoseMlKemEncryptSuite = serde_json::from_str(COSE_ML_KEM_ENCRYPT_VECTORS)
        .expect("ML-KEM COSE_Encrypt vectors must parse");

    for suite in manifest.suites {
        let actual = match suite.id.as_str() {
            "cose-sign1" => sign1.cases.len(),
            "cose-key" => key.cases.len(),
            "cose-key-negative" => negative_key.cases.len(),
            "cose-sign1-pq" => pq_sign1.cases.len(),
            "cose-key-pq" => pq_key.cases.len(),
            "cose-encrypt-ml-kem" => encrypt.cases.len(),
            other => panic!("unknown manifest suite: {other}"),
        };
        assert_eq!(suite.case_count, actual, "case count for {}", suite.id);
    }
}

#[derive(Debug, Deserialize)]
struct CoseSign1Suite {
    cases: Vec<CoseSign1Case>,
}

#[derive(Debug, Deserialize)]
struct CoseSign1Case {
    id: String,
    operation: String,
    algorithm: String,
    kid_hex: String,
    public_key_hex: String,
    payload_hex: String,
    external_aad_hex: Option<String>,
    protected_type: Option<String>,
    x5chain_der_hex: Option<Vec<String>>,
    cose_sign1_hex: String,
    expected_error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CoseKeySuite {
    cases: Vec<CoseKeyCase>,
}

#[derive(Debug, Deserialize)]
struct CoseKeyCase {
    id: String,
    algorithm: String,
    public_key_hex: String,
    cose_key_hex: String,
    #[serde(default)]
    kid_hex: Option<String>,
    multikey: String,
}

#[derive(Debug, Deserialize)]
struct CoseMlKemEncryptSuite {
    cases: Vec<CoseMlKemEncryptCase>,
}

#[derive(Debug, Deserialize)]
struct CoseMlKemEncryptCase {
    id: String,
    kem_algorithm: String,
    mode: String,
    content_algorithm: String,
    private_key_seed_hex: String,
    public_key_hex: String,
    recipient_kid_hex: String,
    plaintext_hex: String,
    external_aad_hex: String,
    supp_priv_info_hex: String,
    supp_priv_info_present: Option<bool>,
    cose_encrypt_hex: String,
}

#[test]
fn portable_cose_sign1_vectors_verify() {
    let suite: CoseSign1Suite =
        serde_json::from_str(COSE_SIGN1_VECTORS).expect("COSE_Sign1 vectors must parse");

    for case in suite.cases {
        let kid = decode_hex(&case.kid_hex);
        let public_key = decode_hex(&case.public_key_hex);
        let payload = decode_hex(&case.payload_hex);
        let cose = decode_hex(&case.cose_sign1_hex);
        let external_aad = decode_hex(case.external_aad_hex.as_deref().unwrap_or(""));

        let result = match case.operation.as_str() {
            "verify_x5chain" => {
                let expected_chain = case
                    .x5chain_der_hex
                    .as_ref()
                    .expect("x5chain vector requires certificates")
                    .iter()
                    .map(|certificate| decode_hex(certificate))
                    .collect::<Vec<_>>();
                cose_verify1_with_x5chain_and_exact_algorithm(
                    &cose,
                    &CosePolicy::new(),
                    |algorithm, chain| {
                        (algorithm == CoseSignatureAlgorithm::Ed25519
                            && chain == expected_chain.as_slice())
                        .then(|| public_key.clone())
                    },
                )
                .map(|verified| {
                    assert_eq!(
                        verified.payload.as_slice(),
                        payload.as_slice(),
                        "{}",
                        case.id
                    );
                    assert_eq!(*verified.x5chain_der, expected_chain, "{}", case.id);
                })
            }
            "verify_attached"
                if case.external_aad_hex.is_some() || case.protected_type.is_some() =>
            {
                let mut policy = CosePolicy::new();
                if let Some(cose_type) = &case.protected_type {
                    policy =
                        policy.with_expected_type(CoseType::MediaType(cose_type.clone().into()));
                }
                cose_verify1_with_policy_and_external_aad(
                    &cose,
                    &external_aad,
                    &policy,
                    |_, requested_kid| resolve_expected_kid(requested_kid, &kid, &public_key),
                )
                .map(|verified| {
                    assert_eq!(
                        verified.payload.as_slice(),
                        payload.as_slice(),
                        "{}",
                        case.id
                    );
                })
            }
            "verify_attached" => cose_verify1(&cose, |_, requested_kid| {
                resolve_expected_kid(requested_kid, &kid, &public_key)
            })
            .map(|verified_payload| {
                assert_eq!(
                    verified_payload.as_slice(),
                    payload.as_slice(),
                    "{}",
                    case.id
                );
            }),
            "verify_detached" => cose_verify1_detached(&cose, &payload, |_, requested_kid| {
                resolve_expected_kid(requested_kid, &kid, &public_key)
            }),
            _ => panic!("unknown vector operation: {}", case.operation),
        };

        // The algorithm field is asserted to be a supported name; the
        // algorithm actually used comes from the message's protected header.
        let _ = algorithm_from_name(&case.algorithm);
        assert_vector_result(&case.id, result, case.expected_error.as_deref());
    }
}

#[test]
fn portable_pq_cose_sign1_vectors_verify() {
    let suite: CoseSign1Suite =
        serde_json::from_str(COSE_PQ_SIGN1_VECTORS).expect("PQ COSE_Sign1 vectors must parse");
    verify_sign1_suite(suite);
}

fn verify_sign1_suite(suite: CoseSign1Suite) {
    for case in suite.cases {
        let kid = decode_hex(&case.kid_hex);
        let public_key = decode_hex(&case.public_key_hex);
        let payload = decode_hex(&case.payload_hex);
        let cose = decode_hex(&case.cose_sign1_hex);

        let result = match case.operation.as_str() {
            "verify_attached" => cose_verify1(&cose, |_, requested_kid| {
                resolve_expected_kid(requested_kid, &kid, &public_key)
            })
            .map(|verified_payload| {
                assert_eq!(
                    verified_payload.as_slice(),
                    payload.as_slice(),
                    "{}",
                    case.id
                );
            }),
            "verify_detached" => cose_verify1_detached(&cose, &payload, |_, requested_kid| {
                resolve_expected_kid(requested_kid, &kid, &public_key)
            }),
            _ => panic!("unknown vector operation: {}", case.operation),
        };

        let _ = algorithm_from_name(&case.algorithm);
        assert_vector_result(&case.id, result, case.expected_error.as_deref());
    }
}

#[test]
fn portable_cose_key_vectors_roundtrip() {
    let suite: CoseKeySuite =
        serde_json::from_str(COSE_KEY_VECTORS).expect("COSE_Key vectors must parse");

    for case in suite.cases {
        let algorithm = algorithm_from_name(&case.algorithm);
        let public_key = decode_hex(&case.public_key_hex);
        let cose_key_bytes = decode_hex(&case.cose_key_hex);

        let decoded_key = cose_key_from_slice(&cose_key_bytes).expect("COSE_Key must decode");
        let expected_kid = decode_hex(case.kid_hex.as_deref().expect("classical kid vector"));
        assert_eq!(
            derive_kid_from_cose_key_public(&decoded_key)
                .expect("canonical public key must derive a kid")
                .as_slice(),
            expected_kid.as_slice(),
            "{}",
            case.id,
        );
        assert_eq!(
            cose_key_to_public_bytes(&decoded_key).expect("public key must extract"),
            public_key,
            "{}",
            case.id
        );
        assert_eq!(
            cose_key_to_vec(&decoded_key)
                .expect("COSE_Key must re-encode")
                .as_slice(),
            cose_key_bytes.as_slice(),
            "{}",
            case.id
        );
        assert_eq!(
            cose_key_to_multikey(&decoded_key)
                .expect("multikey must encode")
                .as_str(),
            case.multikey.as_str(),
            "{}",
            case.id
        );

        let rebuilt_key = if case.algorithm == "ES256" {
            cose_key_from_signature_public_bytes(CoseSignatureAlgorithm::Es256, &public_key)
        } else {
            cose_key_from_public_bytes(algorithm, &public_key)
        }
        .expect("COSE_Key must rebuild");
        assert_eq!(
            cose_key_to_vec(&rebuilt_key)
                .expect("rebuilt COSE_Key must encode")
                .as_slice(),
            cose_key_bytes.as_slice(),
            "{}",
            case.id
        );
    }
}

#[test]
fn ec2_keys_with_omitted_alg_derive_the_curve_default_kid() -> Result<(), CoseError> {
    use ciborium::value::Value;

    let suite: CoseKeySuite =
        serde_json::from_str(COSE_KEY_VECTORS).map_err(|_| CoseError::InvalidFormat)?;
    for case in suite.cases {
        let algorithm = algorithm_from_name(&case.algorithm);
        if !matches!(
            algorithm,
            Algorithm::P256 | Algorithm::P384 | Algorithm::P521 | Algorithm::Secp256k1
        ) {
            continue;
        }
        let raw = decode_hex(&case.cose_key_hex);
        let Value::Map(mut fields) =
            ciborium::de::from_reader(raw.as_slice()).map_err(|_| CoseError::InvalidFormat)?
        else {
            return Err(CoseError::InvalidFormat);
        };
        // COSE_Key alg is label 3. Preserve the independent fixture's
        // public coordinates and all other encoded fields.
        fields.retain(|(label, _)| label.as_integer() != Some(3.into()));
        let mut wire = Vec::new();
        ciborium::ser::into_writer(&Value::Map(fields), &mut wire).map_err(|_| CoseError::Cbor)?;
        let unspecified = cose_key_from_slice(&wire)?;
        assert_eq!(cose_key_signature_algorithm(&unspecified)?, None);
        let public = decode_hex(&case.public_key_hex);
        let canonical = cose_key_from_public_bytes(algorithm, &public)?;
        assert_eq!(
            derive_kid_from_cose_key_public(&unspecified)?.as_slice(),
            derive_kid_from_cose_key_public(&canonical)?.as_slice()
        );
    }
    Ok(())
}

#[test]
fn portable_pq_cose_key_and_multikey_vectors_roundtrip() {
    let suite: CoseKeySuite =
        serde_json::from_str(COSE_PQ_KEY_VECTORS).expect("PQ COSE_Key vectors must parse");

    for case in suite.cases {
        let algorithm = algorithm_from_name(&case.algorithm);
        let public_key = decode_hex(&case.public_key_hex);
        let cose_key_bytes = decode_hex(&case.cose_key_hex);
        let decoded_key = cose_key_from_slice(&cose_key_bytes).expect("PQ COSE_Key must decode");

        assert_eq!(
            cose_key_to_public_bytes(&decoded_key).expect("PQ public key must extract"),
            public_key,
            "{}",
            case.id
        );
        assert_eq!(
            cose_key_to_multikey(&decoded_key)
                .expect("PQ multikey must encode")
                .as_str(),
            case.multikey.as_str(),
            "{}",
            case.id
        );
        let from_multikey =
            multikey_to_cose_key(&case.multikey).expect("PQ Multikey must convert to COSE_Key");
        assert_eq!(
            cose_key_to_vec(&from_multikey)
                .expect("PQ Multikey-derived COSE_Key must encode")
                .as_slice(),
            cose_key_bytes.as_slice(),
            "{}",
            case.id
        );
        let rebuilt =
            cose_key_from_public_bytes(algorithm, &public_key).expect("PQ COSE_Key must rebuild");
        assert_eq!(
            cose_key_to_vec(&rebuilt)
                .expect("PQ COSE_Key must encode")
                .as_slice(),
            cose_key_bytes.as_slice(),
            "{}",
            case.id
        );
    }
}

#[test]
fn portable_cose_key_vectors_roundtrip_reallyme_codec() {
    // Exercise the multikey strings directly at the reallyme-codec layer,
    // independent of this crate's COSE_Key conversion functions.
    use reallyme_codec::multikey::{encode_multikey, parse_multikey};

    let suite: CoseKeySuite =
        serde_json::from_str(COSE_KEY_VECTORS).expect("COSE_Key vectors must parse");

    for case in suite.cases {
        let public_key = decode_hex(&case.public_key_hex);
        let codec_name = multikey_codec_name(&case.algorithm);

        assert_eq!(
            encode_multikey(codec_name, &public_key).expect("codec multikey must encode"),
            case.multikey,
            "{}",
            case.id
        );

        let parsed = parse_multikey(&case.multikey).expect("codec multikey must parse");
        assert_eq!(parsed.codec_name(), codec_name, "{}", case.id);
        assert_eq!(parsed.public_key(), public_key, "{}", case.id);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[test]
fn deterministic_ml_kem_cose_encrypt_vectors_decrypt_and_preserve_metadata() {
    let suite: CoseMlKemEncryptSuite = serde_json::from_str(COSE_ML_KEM_ENCRYPT_VECTORS)
        .expect("ML-KEM COSE_Encrypt vectors must parse");

    for case in suite.cases {
        let (crypto_algorithm, kem_algorithm) = ml_kem_algorithm_from_name(&case.kem_algorithm);
        let content_algorithm = content_algorithm_from_name(&case.content_algorithm);
        let mode = ml_kem_mode_from_name(&case.mode);
        let private_key = Zeroizing::new(decode_hex(&case.private_key_seed_hex));
        let public_key = decode_hex(&case.public_key_hex);
        let kid = decode_hex(&case.recipient_kid_hex);
        let plaintext = decode_hex(&case.plaintext_hex);
        let external_aad = decode_hex(&case.external_aad_hex);
        let supp_priv_info = decode_hex(&case.supp_priv_info_hex);
        let supp_priv_info_ref = case
            .supp_priv_info_present
            .unwrap_or(true)
            .then_some(supp_priv_info.as_slice());
        let cose_encrypt = decode_hex(&case.cose_encrypt_hex);

        let public_cose_key = cose_key_from_public_bytes(crypto_algorithm, &public_key)
            .expect("vector public key must form a COSE_Key");
        let private_cose_key =
            cose_key_from_private_bytes(crypto_algorithm, &private_key, Some(&public_key))
                .expect("vector seed and public key must form a private COSE_Key");
        assert_eq!(
            cose_key_to_public_bytes(&private_cose_key).expect("public parameter must extract"),
            public_key
        );
        assert_eq!(
            derive_kid_from_cose_key_public(&private_cose_key)
                .expect("private COSE_Key must derive a public kid")
                .as_slice(),
            kid.as_slice()
        );
        assert_eq!(
            derive_kid_from_cose_key_public(&public_cose_key)
                .expect("vector public COSE_Key must derive a kid")
                .as_slice(),
            kid.as_slice(),
            "{}",
            case.id
        );

        let decrypted = cose_decrypt_ml_kem_with_external_aad(
            &CoseMlKemDecryptRequest::new(&cose_encrypt, &private_key, &kid, supp_priv_info_ref),
            &external_aad,
        )
        .expect("committed ML-KEM COSE_Encrypt vector must decrypt");

        assert_eq!(decrypted.plaintext.as_slice(), plaintext, "{}", case.id);
        assert_eq!(decrypted.kem_algorithm, kem_algorithm, "{}", case.id);
        assert_eq!(
            decrypted.content_algorithm, content_algorithm,
            "{}",
            case.id
        );
        assert_eq!(decrypted.mode, mode, "{}", case.id);
        assert_eq!(decrypted.kid.as_slice(), kid, "{}", case.id);
    }
}

fn multikey_codec_name(algorithm: &str) -> &'static str {
    match algorithm {
        "Ed25519" => "ed25519-pub",
        "X25519" => "x25519-pub",
        "ES256" | "P256" => "p256-pub",
        "P384" => "p384-pub",
        "P521" => "p521-pub",
        "Secp256k1" => "secp256k1-pub",
        other => panic!("unsupported algorithm name: {other}"),
    }
}

fn ml_kem_algorithm_from_name(name: &str) -> (Algorithm, CoseMlKemAlgorithm) {
    match name {
        "ML-KEM-512" => (Algorithm::MlKem512, CoseMlKemAlgorithm::MlKem512),
        "ML-KEM-768" => (Algorithm::MlKem768, CoseMlKemAlgorithm::MlKem768),
        "ML-KEM-1024" => (Algorithm::MlKem1024, CoseMlKemAlgorithm::MlKem1024),
        other => panic!("unsupported ML-KEM algorithm name: {other}"),
    }
}

fn content_algorithm_from_name(name: &str) -> CoseContentEncryptionAlgorithm {
    match name {
        "A128GCM" => CoseContentEncryptionAlgorithm::Aes128Gcm,
        "A192GCM" => CoseContentEncryptionAlgorithm::Aes192Gcm,
        "A256GCM" => CoseContentEncryptionAlgorithm::Aes256Gcm,
        other => panic!("unsupported content algorithm name: {other}"),
    }
}

fn ml_kem_mode_from_name(name: &str) -> CoseMlKemMode {
    match name {
        "direct" => CoseMlKemMode::Direct,
        "key_wrap" => CoseMlKemMode::KeyWrap,
        other => panic!("unsupported ML-KEM mode name: {other}"),
    }
}

fn resolve_expected_kid(
    requested_kid: &[u8],
    expected_kid: &[u8],
    public_key: &[u8],
) -> Option<Vec<u8>> {
    if requested_kid == expected_kid {
        Some(public_key.to_vec())
    } else {
        None
    }
}

fn assert_vector_result(id: &str, result: Result<(), CoseError>, expected_error: Option<&str>) {
    match expected_error {
        Some(name) => {
            assert_eq!(
                result.expect_err(id),
                cose_error_from_name(id, name),
                "{id}"
            );
        }
        None => result.expect(id),
    }
}

fn cose_error_from_name(id: &str, name: &str) -> CoseError {
    match name {
        "InvalidSignature" => CoseError::InvalidSignature,
        "InvalidSignatureEncoding" => CoseError::InvalidSignatureEncoding,
        "MissingKid" => CoseError::MissingKid,
        "KeyNotResolved" => CoseError::KeyNotResolved,
        "MissingPayload" => CoseError::MissingPayload,
        "InvalidFormat" => CoseError::InvalidFormat,
        "UnsupportedAlgorithm" => CoseError::UnsupportedAlgorithm,
        "UnsupportedCriticalHeader" => CoseError::UnsupportedCriticalHeader,
        "UnprotectedHeaderNotAllowed" => CoseError::UnprotectedHeaderNotAllowed,
        "ResourceLimitExceeded" => CoseError::ResourceLimitExceeded,
        "NonCanonicalCbor" => CoseError::NonCanonicalCbor,
        "UnexpectedCborTag" => CoseError::UnexpectedCborTag,
        "Cbor" => CoseError::Cbor,
        other => panic!("unsupported expected error in vector {id}: {other}"),
    }
}

fn algorithm_from_name(name: &str) -> Algorithm {
    match name {
        "Ed25519" => Algorithm::Ed25519,
        "ES256" | "P256" => Algorithm::P256,
        "P384" => Algorithm::P384,
        "P521" => Algorithm::P521,
        "Secp256k1" => Algorithm::Secp256k1,
        "X25519" => Algorithm::X25519,
        "ML-DSA-44" => Algorithm::MlDsa44,
        "ML-DSA-65" => Algorithm::MlDsa65,
        "ML-DSA-87" => Algorithm::MlDsa87,
        "ML-KEM-512" => Algorithm::MlKem512,
        "ML-KEM-768" => Algorithm::MlKem768,
        "ML-KEM-1024" => Algorithm::MlKem1024,
        _ => panic!("unsupported algorithm name: {name}"),
    }
}

fn decode_hex(input: &str) -> Vec<u8> {
    assert_eq!(input.len() % 2, 0, "hex input must have an even length");

    let (pairs, remainder) = input.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty(), "hex input must have an even length");

    pairs
        .iter()
        .map(|chunk| {
            let high = decode_hex_nibble(chunk[0]);
            let low = decode_hex_nibble(chunk[1]);
            (high << 4) | low
        })
        .collect()
}

fn decode_hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("invalid hex character"),
    }
}
