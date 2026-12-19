// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_cose::{
    cose_key_from_signature_private_bytes, cose_key_from_slice, cose_key_signature_algorithm,
    cose_key_to_private_bytes, cose_key_to_vec,
    cose_sign1_detached_with_signature_algorithm_and_external_aad,
    cose_sign1_with_signature_algorithm, cose_verify1_detached_with_exact_algorithm,
    cose_verify1_with_exact_algorithm, CoseError, CosePolicy, CoseSign1EncodeOptions,
    CoseSignatureAlgorithm,
};
use serde_json::Value;
use zeroize::Zeroizing;

const CALLER_HEADROOM_BYTES: usize = 32_768;
const CALLER_MARKER: u8 = 0x59;
const AAD: &[u8] = b"COSE stack contract external AAD";
const VECTORS: &str = include_str!("../../../../vectors/cose-sign1.json");

// These scalars are committed public test material. Owned copies still use
// clearing buffers so the test exercises the same ownership as a consumer.
pub(super) struct Fixture {
    registration: CoseSignatureAlgorithm,
    public: Zeroizing<Vec<u8>>,
    private: Zeroizing<Vec<u8>>,
    kid: Zeroizing<Vec<u8>>,
    payload: Zeroizing<Vec<u8>>,
    attached: Zeroizing<Vec<u8>>,
}

pub(super) fn fixture(selected: &str) -> Result<Fixture, CoseError> {
    let (id, registration) = match selected {
        "esp256" => ("cose-sign1-es256-attached", CoseSignatureAlgorithm::Esp256),
        "es256" => (
            "cose-sign1-es256-registration-attached",
            CoseSignatureAlgorithm::Es256,
        ),
        "esp384" => ("cose-sign1-es384-attached", CoseSignatureAlgorithm::Esp384),
        "esp512" => ("cose-sign1-es512-attached", CoseSignatureAlgorithm::Esp512),
        _ => return Err(CoseError::InvalidFormat),
    };
    let vectors: Value = serde_json::from_str(VECTORS).map_err(|_| CoseError::InvalidFormat)?;
    let case = vectors["cases"]
        .as_array()
        .and_then(|cases| cases.iter().find(|case| case["id"] == id))
        .ok_or(CoseError::InvalidFormat)?;
    let bytes = |name: &str| {
        let encoded = case[name].as_str().ok_or(CoseError::InvalidFormat)?;
        hex::decode(encoded)
            .map(Zeroizing::new)
            .map_err(|_| CoseError::InvalidFormat)
    };
    Ok(Fixture {
        registration,
        public: bytes("public_key_hex")?,
        private: bytes("private_key_seed_hex")?,
        kid: bytes("kid_hex")?,
        payload: bytes("payload_hex")?,
        attached: bytes("cose_sign1_hex")?,
    })
}

#[inline(never)]
pub(super) fn exercise_with_headroom(case: &Fixture) -> Result<(), CoseError> {
    // Keep a real caller frame live across both the backend and its cleanup.
    // It must survive unchanged; only retired backend frames may be erased.
    let mut caller = Zeroizing::new([CALLER_MARKER; CALLER_HEADROOM_BYTES]);
    core::hint::black_box(caller.as_mut_slice());
    exercise(case)?;
    core::hint::black_box(caller.as_slice());
    assert!(caller.iter().all(|byte| *byte == CALLER_MARKER));
    Ok(())
}

fn exercise(case: &Fixture) -> Result<(), CoseError> {
    let zero_scalar = Zeroizing::new(vec![0; case.private.len()]);
    assert_eq!(
        cose_sign1_with_signature_algorithm(
            case.registration,
            &case.payload,
            &zero_scalar,
            Some(&case.kid),
        )
        .err(),
        Some(CoseError::InvalidKeyMaterial)
    );

    let mut other_scalar = Zeroizing::new(vec![0; case.private.len()]);
    *other_scalar.last_mut().ok_or(CoseError::InvalidFormat)? = 2;
    assert_eq!(
        cose_key_from_signature_private_bytes(
            case.registration,
            &other_scalar,
            Some(&case.public),
        )
        .err(),
        Some(CoseError::InvalidKeyMaterial)
    );

    let key = cose_key_from_signature_private_bytes(
        case.registration,
        &case.private,
        Some(&case.public),
    )?;
    let encoded_key = cose_key_to_vec(&key)?;
    let imported = cose_key_from_slice(&encoded_key)?;
    assert_eq!(
        cose_key_signature_algorithm(&imported)?,
        Some(case.registration)
    );
    let private = cose_key_to_private_bytes(&imported)?;
    assert!(private.as_slice() == case.private.as_slice());

    let attached = cose_sign1_with_signature_algorithm(
        case.registration,
        &case.payload,
        &private,
        Some(&case.kid),
    )?;
    assert!(attached.as_slice() == case.attached.as_slice());
    let policy = CosePolicy::new().allow_cose_algorithm(case.registration)?;
    let resolve = |algorithm, kid: &[u8]| {
        (algorithm == case.registration && kid == case.kid.as_slice()).then(|| case.public.to_vec())
    };
    let verified = cose_verify1_with_exact_algorithm(&attached, &[], &policy, resolve)?;
    assert!(verified.payload.as_slice() == case.payload.as_slice());
    assert_eq!(
        cose_verify1_with_exact_algorithm(&attached, AAD, &policy, resolve).err(),
        Some(CoseError::InvalidSignature)
    );

    let detached = cose_sign1_detached_with_signature_algorithm_and_external_aad(
        case.registration,
        &case.payload,
        &private,
        Some(&case.kid),
        AAD,
        CoseSign1EncodeOptions::default(),
    )?;
    let _verified_detached = cose_verify1_detached_with_exact_algorithm(
        &detached,
        &case.payload,
        AAD,
        &policy,
        resolve,
    )?;
    assert_eq!(
        cose_verify1_detached_with_exact_algorithm(
            &detached,
            b"changed payload",
            AAD,
            &policy,
            resolve,
        )
        .err(),
        Some(CoseError::InvalidSignature)
    );
    let mut tampered = detached.clone();
    *tampered.last_mut().ok_or(CoseError::InvalidFormat)? ^= 1;
    assert_eq!(
        cose_verify1_detached_with_exact_algorithm(
            &tampered,
            &case.payload,
            AAD,
            &policy,
            resolve,
        )
        .err(),
        Some(CoseError::InvalidSignature)
    );
    Ok(())
}
