#![allow(missing_docs, clippy::expect_used, clippy::unwrap_used)]
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_cose::{
    cose_key_from_public_bytes, cose_key_from_signature_public_bytes,
    cose_key_from_signature_public_bytes_with_encoding, cose_key_from_slice,
    cose_key_to_public_bytes, cose_key_to_vec, derive_kid_from_cose_key_public, Algorithm,
    CoseEc2PointEncoding, CoseError, CoseSignatureAlgorithm,
};
use serde::Deserialize;

use super::support::{gen_ed25519, gen_p256, gen_p384, gen_p521, gen_secp256k1};

#[derive(Deserialize)]
struct NegativeEd25519KeySuite {
    cases: Vec<NegativeEd25519KeyCase>,
}

#[derive(Deserialize)]
struct NegativeEd25519KeyCase {
    id: String,
    public_key_hex: String,
    cose_key_hex: String,
    expected_error: String,
}

#[test]
fn ed25519_invalid_points_cannot_enter_cose_key_api() {
    let suite: NegativeEd25519KeySuite =
        serde_json::from_str(include_str!("../../../../vectors/cose-key-negative.json"))
            .expect("committed negative key vectors must parse");
    for case in suite.cases {
        assert_eq!(case.expected_error, "invalid_key_material", "{}", case.id);
        let public_key = hex::decode(&case.public_key_hex).expect("fixed public key hex");
        let encoded_key = hex::decode(&case.cose_key_hex).expect("fixed COSE_Key hex");
        assert_eq!(
            cose_key_from_public_bytes(Algorithm::Ed25519, &public_key).err(),
            Some(CoseError::InvalidKeyMaterial),
            "{} direct constructor",
            case.id
        );
        assert_eq!(
            cose_key_from_slice(&encoded_key).err(),
            Some(CoseError::InvalidKeyMaterial),
            "{} CBOR constructor",
            case.id
        );
    }
}

#[test]
fn x25519_noncanonical_encodings_cannot_acquire_distinct_identifiers() {
    let mut canonical = [0_u8; 32];
    canonical[0] = 9;
    assert!(cose_key_from_public_bytes(Algorithm::X25519, &canonical).is_ok());

    let mut high_bit = canonical;
    high_bit[31] = 0x80;
    let mut p_plus_nine = [0xff_u8; 32];
    p_plus_nine[0] = 0xf6;
    p_plus_nine[31] = 0x7f;
    for encoding in [high_bit, p_plus_nine] {
        assert_eq!(
            cose_key_from_public_bytes(Algorithm::X25519, &encoding).err(),
            Some(CoseError::InvalidKeyMaterial),
        );
    }
}

#[test]
fn cose_key_label_zero_is_rejected_at_parse() {
    // A canonical one-entry map exercises the parameter-label check before
    // profile validation can reject the missing key type for another reason.
    assert_eq!(
        cose_key_from_slice(&[0xa1, 0x00, 0x00]).err(),
        Some(CoseError::InvalidFormat),
    );
}

#[test]
fn public_signing_key_operations_allow_verify_but_reject_sign() {
    use ciborium::value::Value;

    let key = gen_ed25519();
    let public =
        cose_key_from_public_bytes(key.alg, &key.public).expect("fixed public key must construct");
    let encoded = cose_key_to_vec(&public).expect("fixed public key must encode");
    let value: Value = ciborium::de::from_reader(encoded.as_slice())
        .expect("fixed public key must decode as CBOR");
    let entries = value.as_map().expect("COSE_Key must encode as a map");

    for (operation, expected) in [(2_i64, None), (1_i64, Some(CoseError::InvalidKeyMaterial))] {
        let mut with_operations = entries.clone();
        let insert_at = with_operations
            .iter()
            .position(|(label, _)| {
                label
                    .as_integer()
                    .is_some_and(|integer| i128::from(integer) < 0)
            })
            .unwrap_or(with_operations.len());
        with_operations.insert(
            insert_at,
            (
                Value::Integer(4.into()),
                Value::Array(vec![Value::Integer(operation.into())]),
            ),
        );
        let mut encoded_with_operations = Vec::new();
        ciborium::ser::into_writer(&Value::Map(with_operations), &mut encoded_with_operations)
            .expect("test key must encode");
        assert_eq!(
            cose_key_from_slice(&encoded_with_operations).err(),
            expected,
            "key operation {operation}"
        );
    }
}

#[test]
fn cose_key_ed25519_roundtrip() {
    let k = gen_ed25519();

    let cose_key = cose_key_from_public_bytes(k.alg, &k.public).unwrap();

    let out = cose_key_to_public_bytes(&cose_key).unwrap();

    assert_eq!(out, k.public);
}

#[test]
fn cose_key_p256_roundtrip() {
    let k = gen_p256();

    let cose_key = cose_key_from_public_bytes(k.alg, &k.public).unwrap();

    let out = cose_key_to_public_bytes(&cose_key).unwrap();

    assert_eq!(out, k.public);
}

#[test]
fn exact_es256_full_coordinates_are_explicit_and_identity_stable() {
    use ciborium::value::Value;
    use coset::{iana, CborSerializable, CoseKey as RawCoseKey, Label};

    let fixture = gen_p256();
    let compact =
        cose_key_from_signature_public_bytes(CoseSignatureAlgorithm::Es256, &fixture.public)
            .expect("compact ES256 key");
    let full = cose_key_from_signature_public_bytes_with_encoding(
        CoseSignatureAlgorithm::Es256,
        &fixture.public,
        CoseEc2PointEncoding::FullCoordinates,
    )
    .expect("full-coordinate ES256 key");
    let compact_wire =
        RawCoseKey::from_slice(&cose_key_to_vec(&compact).expect("compact encoding"))
            .expect("compact wire key");
    let full_wire = RawCoseKey::from_slice(&cose_key_to_vec(&full).expect("full encoding"))
        .expect("full wire key");
    let y_label = Label::Int(iana::Ec2KeyParameter::Y as i64);

    let compact_y = compact_wire
        .params
        .iter()
        .find_map(|(label, value)| (label == &y_label).then_some(value))
        .expect("compact Y");
    let full_y = full_wire
        .params
        .iter()
        .find_map(|(label, value)| (label == &y_label).then_some(value))
        .expect("full Y");

    assert!(matches!(compact_y, Value::Bool(_)));
    assert_eq!(full_y.as_bytes().map(Vec::len), Some(32));
    assert_eq!(
        derive_kid_from_cose_key_public(&compact).expect("compact kid"),
        derive_kid_from_cose_key_public(&full).expect("full kid"),
    );
    assert_eq!(
        cose_key_to_public_bytes(&full).expect("full public bytes"),
        fixture.public,
    );
}

#[test]
fn cose_key_p384_roundtrip() {
    let k = gen_p384();

    let cose_key = cose_key_from_public_bytes(k.alg, &k.public).unwrap();

    let out = cose_key_to_public_bytes(&cose_key).unwrap();

    assert_eq!(out, k.public);
}

#[test]
fn cose_key_p521_roundtrip() {
    let k = gen_p521();

    let cose_key = cose_key_from_public_bytes(k.alg, &k.public).unwrap();

    let out = cose_key_to_public_bytes(&cose_key).unwrap();

    assert_eq!(out, k.public);
}

#[test]
fn cose_key_secp256k1_roundtrip() {
    let k = gen_secp256k1();

    let cose_key = cose_key_from_public_bytes(k.alg, &k.public).unwrap();

    let out = cose_key_to_public_bytes(&cose_key).unwrap();

    assert_eq!(out, k.public);
}

#[test]
fn cose_key_rejects_invalid_ec_length() {
    let bad = vec![0u8; 10];

    let res = cose_key_from_public_bytes(Algorithm::P256, &bad);

    assert_eq!(res.err(), Some(CoseError::InvalidKeyMaterial));
}

#[test]
fn cose_key_rejects_off_curve_raw_and_uncompressed_points() {
    for key in [gen_p256(), gen_p384(), gen_p521(), gen_secp256k1()] {
        let uncompressed =
            uncompressed_public_key(&key).expect("fixture must use a supported EC algorithm");
        let raw = uncompressed
            .get(1..)
            .expect("fixed SEC1 fixture must contain a prefix");
        let _ = cose_key_from_public_bytes(key.alg, raw)
            .expect("valid raw point must remain supported");
        let _ = cose_key_from_public_bytes(key.alg, &uncompressed)
            .expect("valid uncompressed point must remain supported");

        let mut invalid_uncompressed = uncompressed;
        let last = invalid_uncompressed
            .last_mut()
            .expect("fixed SEC1 fixture must contain coordinates");
        *last = last.wrapping_add(2);
        let invalid_raw = invalid_uncompressed
            .get(1..)
            .expect("fixed SEC1 fixture must contain a prefix");

        assert_eq!(
            cose_key_from_public_bytes(key.alg, invalid_raw).err(),
            Some(CoseError::InvalidKeyMaterial),
            "{:?}",
            key.alg,
        );
        assert_eq!(
            cose_key_from_public_bytes(key.alg, &invalid_uncompressed).err(),
            Some(CoseError::InvalidKeyMaterial),
            "{:?}",
            key.alg,
        );
    }
}

fn uncompressed_public_key(key: &super::support::TestKey) -> Option<Vec<u8>> {
    match key.alg {
        Algorithm::P256 => Some(
            reallyme_crypto::operations::key_encoding::decompress_p256_public_key(&key.public)
                .expect("P-256 fixture must decompress"),
        ),
        Algorithm::P384 => Some(
            reallyme_crypto::operations::key_encoding::decompress_p384_public_key(&key.public)
                .expect("P-384 fixture must decompress"),
        ),
        Algorithm::P521 => Some(
            reallyme_crypto::operations::key_encoding::decompress_p521_public_key(&key.public)
                .expect("P-521 fixture must decompress"),
        ),
        Algorithm::Secp256k1 => {
            let (x, y) =
                reallyme_crypto::operations::key_encoding::decompress_secp256k1_public_key(
                    &key.public,
                )
                .expect("secp256k1 fixture must decompress");
            let mut uncompressed = Vec::with_capacity(65);
            uncompressed.push(0x04);
            uncompressed.extend_from_slice(&x);
            uncompressed.extend_from_slice(&y);
            Some(uncompressed)
        }
        _ => None,
    }
}

#[test]
fn parsed_ec2_coordinates_are_validated_without_changing_compressed_key_identity() {
    use ciborium::value::Value;
    use coset::{iana, CborSerializable, CoseKey, Label};
    use reallyme_cose::{cose_key_from_slice, cose_key_to_vec, derive_kid_from_cose_key_public};

    for fixture in [gen_p256(), gen_p384(), gen_p521(), gen_secp256k1()] {
        let key = cose_key_from_public_bytes(fixture.alg, &fixture.public).expect("public key");
        let compressed = cose_key_to_vec(&key).expect("encoding");
        let mut wire = CoseKey::from_slice(&compressed).expect("coset key");
        let point = uncompressed_public_key(&fixture).expect("supported curve");
        let coordinate_len = point.len().checked_sub(1).expect("prefix") / 2;
        let y = point.get(1 + coordinate_len..).expect("Y coordinate");
        let y_label = Label::Int(iana::Ec2KeyParameter::Y as i64);
        let (_, value) = wire
            .params
            .iter_mut()
            .find(|(label, _)| *label == y_label)
            .expect("Y");
        *value = Value::Bytes(y.to_vec());
        let uncompressed = wire.to_vec().expect("uncompressed COSE key");
        let parsed = cose_key_from_slice(&uncompressed).expect("valid full coordinates");
        assert_eq!(
            cose_key_to_vec(&parsed).expect("round trip").as_slice(),
            uncompressed
        );
        assert_eq!(
            cose_key_to_public_bytes(&parsed).expect("public bytes"),
            fixture.public
        );
        assert_eq!(
            derive_kid_from_cose_key_public(&parsed).expect("uncompressed kid"),
            derive_kid_from_cose_key_public(&key).expect("compressed kid"),
        );

        let mut malformed = CoseKey::from_slice(&uncompressed).expect("coset key");
        let (_, value) = malformed
            .params
            .iter_mut()
            .find(|(label, _)| *label == y_label)
            .expect("Y");
        let bytes = value.as_bytes_mut().expect("Y bytes");
        // Changing an upper byte preserves the parity consumed by the old
        // implementation. The supplied point itself must still be checked.
        bytes[0] ^= 0x80;
        assert_eq!(
            cose_key_from_slice(&malformed.to_vec().expect("malformed key")).err(),
            Some(CoseError::InvalidKeyMaterial),
            "{:?}",
            fixture.alg,
        );
    }
}

#[test]
fn cose_key_rejects_wrong_length_ml_kem_public_key() {
    let k = gen_ed25519();

    let res = cose_key_from_public_bytes(Algorithm::MlKem1024, &k.public);

    assert_eq!(res.err(), Some(CoseError::InvalidKeyMaterial));
}

#[test]
fn cose_key_ml_kem_public_roundtrips() {
    let keypairs = [
        (
            Algorithm::MlKem512,
            reallyme_crypto::ml_kem_512::generate_ml_kem_512_keypair()
                .expect("ML-KEM-512 key generation"),
        ),
        (
            Algorithm::MlKem768,
            reallyme_crypto::ml_kem_768::generate_ml_kem_768_keypair()
                .expect("ML-KEM-768 key generation"),
        ),
        (
            Algorithm::MlKem1024,
            reallyme_crypto::ml_kem_1024::generate_ml_kem_1024_keypair()
                .expect("ML-KEM-1024 key generation"),
        ),
    ];

    for (algorithm, (public_key, _)) in keypairs {
        let cose_key = cose_key_from_public_bytes(algorithm, &public_key)
            .expect("build ML-KEM public COSE_Key");
        let encoded = reallyme_cose::cose_key_to_vec(&cose_key).expect("encode COSE_Key");
        let decoded = reallyme_cose::cose_key_from_slice(&encoded).expect("decode COSE_Key");
        assert_eq!(
            cose_key_to_public_bytes(&decoded).expect("extract public key"),
            public_key,
        );
    }
}

#[test]
fn cose_key_rejects_wrong_length_ed25519_public() {
    use reallyme_cose::CoseError;

    for len in [0_usize, 31, 33] {
        let res = cose_key_from_public_bytes(Algorithm::Ed25519, &vec![7_u8; len]);
        assert_eq!(res.err(), Some(CoseError::InvalidKeyMaterial), "len {len}");
    }
}

#[test]
fn cose_key_rejects_wrong_length_x25519_public() {
    use reallyme_cose::CoseError;

    let res = cose_key_from_public_bytes(Algorithm::X25519, &[7_u8; 31]);
    assert_eq!(res.err(), Some(CoseError::InvalidKeyMaterial));
}

#[test]
fn cose_key_rejects_all_canonical_x25519_low_order_public_keys() {
    use reallyme_cose::CoseError;

    // Canonical low-order Montgomery encodings from curve25519-dalek's
    // X25519_LOW_ORDER_POINTS table. Pinning the full set here proves the COSE
    // key boundary preserves reallyme-crypto's contributory-behavior policy.
    for encoded in [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ] {
        let public_key = decode_hex_32(encoded).expect("fixed X25519 test vector must decode");
        let result = cose_key_from_public_bytes(Algorithm::X25519, &public_key);
        assert_eq!(
            result.err(),
            Some(CoseError::InvalidKeyMaterial),
            "{encoded}"
        );
    }
}

#[test]
fn cose_key_rejects_all_known_ed25519_low_order_public_key_encodings() {
    use reallyme_cose::CoseError;

    // These are the canonical low-order Edwards encodings and non-canonical
    // aliases documented by the C2SP CCTV Ed25519 corpus. The primitive corpus
    // remains in reallyme-crypto; this pins the COSE boundary's stricter policy.
    for encoded in [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ] {
        let public_key = decode_hex_32(encoded).expect("fixed Ed25519 test vector must decode");
        let result = cose_key_from_public_bytes(Algorithm::Ed25519, &public_key);
        assert_eq!(
            result.err(),
            Some(CoseError::InvalidKeyMaterial),
            "{encoded}"
        );
    }
}

fn decode_hex_32(encoded: &str) -> Option<[u8; 32]> {
    if encoded.len() != 64 {
        return None;
    }
    let mut output = [0_u8; 32];
    let (pairs, remainder) = encoded.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    for (slot, pair) in output.iter_mut().zip(pairs.iter()) {
        let high = decode_hex_nibble(pair[0])?;
        let low = decode_hex_nibble(pair[1])?;
        *slot = high.checked_mul(16)?.checked_add(low)?;
    }
    Some(output)
}

const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
