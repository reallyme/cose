// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decoded key and sign1 byte strings from RFC 9964 Appendix A.2.
//! The published all-zero seeds are test inputs only.

use reallyme_cose::{
    cose_key_from_slice, cose_key_signature_algorithm, cose_key_to_private_bytes,
    cose_key_to_public_bytes, cose_key_to_vec, cose_sign1, cose_verify1,
    derive_kid_from_cose_key_public, CoseError, CoseSignatureAlgorithm,
};
use zeroize::Zeroizing;

const EXAMPLES: [(&[u8], &[u8]); 3] = [
    (
        include_bytes!("../fixtures/rfc9964-44-key.cbor"),
        include_bytes!("../fixtures/rfc9964-44-sign1.cbor"),
    ),
    (
        include_bytes!("../fixtures/rfc9964-65-key.cbor"),
        include_bytes!("../fixtures/rfc9964-65-sign1.cbor"),
    ),
    (
        include_bytes!("../fixtures/rfc9964-87-key.cbor"),
        include_bytes!("../fixtures/rfc9964-87-sign1.cbor"),
    ),
];

const SEED_ENTRY_BYTES: usize = 35;
const PUBLISHED_KID: core::ops::Range<usize> = 4..36;
const PAYLOAD: &[u8] = b"hello post quantum signatures";

#[test]
fn published_keys_thumbprints_and_tagged_signatures() -> Result<(), CoseError> {
    let registrations = [
        CoseSignatureAlgorithm::MlDsa44,
        CoseSignatureAlgorithm::MlDsa65,
        CoseSignatureAlgorithm::MlDsa87,
    ];
    for (example, expected) in EXAMPLES.into_iter().zip(registrations) {
        let encoded = Zeroizing::new(example.0.to_vec());
        let key = cose_key_from_slice(&encoded)?;
        assert_eq!(cose_key_signature_algorithm(&key)?, Some(expected));
        let seed = cose_key_to_private_bytes(&key)?;
        assert_eq!(seed.as_slice(), &[0; 32]);
        let public = cose_key_to_public_bytes(&key)?;
        let kid = derive_kid_from_cose_key_public(&key)?;
        let resolve =
            |alg, id: &[u8]| (alg == expected && id == kid.as_slice()).then(|| public.clone());
        let mut message = example.1.to_vec();
        assert_eq!(cose_verify1(&message, resolve)?.as_slice(), PAYLOAD);
        *message.last_mut().unwrap() ^= 1;
        assert_eq!(
            cose_verify1(&message, resolve),
            Err(CoseError::InvalidSignature)
        );

        let signed = cose_sign1(expected.crypto_algorithm()?, PAYLOAD, &seed, Some(&kid))?;
        assert_eq!(cose_verify1(&signed, resolve)?.as_slice(), PAYLOAD);
        let canonical = cose_key_to_vec(&key)?;
        assert!(canonical.starts_with(&[0xa5, 1, 7, 2]));
        assert_eq!(
            cose_key_to_vec(&cose_key_from_slice(&canonical)?)?,
            canonical
        );
    }
    Ok(())
}

#[cfg(feature = "wire")]
pub(super) fn published_keys() -> [Zeroizing<Vec<u8>>; 3] {
    EXAMPLES.map(|example| Zeroizing::new(example.0.to_vec()))
}

#[test]
fn kid_first_public_projection_uses_the_same_thumbprint() -> Result<(), CoseError> {
    // Remove the complete -2: h'...' pair, retaining the received map order.
    for example in EXAMPLES {
        let mut encoded = Zeroizing::new(example.0.to_vec());
        let end = encoded.len().checked_sub(SEED_ENTRY_BYTES).unwrap();
        encoded.truncate(end);
        encoded[0] = 0xa4;
        let key = cose_key_from_slice(&encoded)?;
        assert_eq!(
            derive_kid_from_cose_key_public(&key)?.as_slice(),
            &encoded[PUBLISHED_KID]
        );
        assert_eq!(
            cose_key_to_private_bytes(&key),
            Err(CoseError::MissingKeyMaterial)
        );
    }
    Ok(())
}

#[test]
fn kid_first_exception_rejects_other_layouts_and_nonpreferred_encodings() {
    for input in [
        "a4024101010103322040",       // OKP
        "a40241010107033830205800",   // non-minimal byte string
        "a402410101070338302140",     // priv without pub
        "a40241010107204003382f",     // pub before alg
        "a4024101010703382f20a0",     // nested map
        "a5024101010703382f20402240", // extra parameter
        "a4024101010703262040",       // unrelated algorithm
    ] {
        assert_eq!(
            cose_key_from_slice(&hex::decode(input).unwrap()).err(),
            Some(CoseError::NonCanonicalCbor)
        );
    }
}

#[test]
fn kid_first_private_keys_require_matching_seeds_and_reject_expanded_keys() {
    for (example, expanded_len) in EXAMPLES.into_iter().zip([2560_u16, 4032, 4896]) {
        let mut encoded = Zeroizing::new(example.0.to_vec());
        *encoded.last_mut().unwrap() ^= 1;
        assert_eq!(
            cose_key_from_slice(&encoded).err(),
            Some(CoseError::InvalidKeyMaterial)
        );

        let end = encoded.len().checked_sub(SEED_ENTRY_BYTES).unwrap();
        encoded.truncate(end);
        encoded.extend_from_slice(&[0x21, 0x59]);
        encoded.extend_from_slice(&expanded_len.to_be_bytes());
        encoded.extend(core::iter::repeat_n(0, usize::from(expanded_len)));
        assert_eq!(
            cose_key_from_slice(&encoded).err(),
            Some(CoseError::InvalidKeyMaterial)
        );
    }
}
