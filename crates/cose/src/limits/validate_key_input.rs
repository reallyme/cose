// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Admission of the kid-first ML-DSA keys in RFC 9964 Appendix A.2.

use coset::iana::{self, EnumI64};
use reallyme_codec::cbor::general::{self, MajorType};

use super::validate_cose_key_bytes;
use crate::{cbor_boundary, CoseError};

pub(crate) fn validate_key_input(bytes: &[u8]) -> Result<(), CoseError> {
    match validate_cose_key_bytes(bytes) {
        Err(CoseError::NonCanonicalCbor) => validate_kid_first_ml_dsa(bytes),
        result => result,
    }
}

fn validate_kid_first_ml_dsa(bytes: &[u8]) -> Result<(), CoseError> {
    // The strict pass already enforced the byte limit. Recheck preferred
    // widths and uniqueness over the entire input before allowing the one
    // ordering difference. No extensions or nested maps enter this path.
    let profile = cbor_boundary::preferred(false)?
        .with_floats(general::FloatPolicy::Reject)
        .with_map_ordering(general::MapOrdering::Received);
    let item = general::validate_exact(bytes, profile, cbor_boundary::limits()?)
        .map_err(|error| cbor_boundary::primitive_error(error, bytes))?;
    let map = item.frame();
    let invalid = CoseError::NonCanonicalCbor;
    if map.header().major_type() != MajorType::Map {
        return Err(invalid);
    }
    let mut fields = map.children().map_err(cbor_boundary::error)?;
    let mut next = || fields.next().ok_or(invalid)?.map_err(cbor_boundary::error);
    let integer = |field: general::Frame<'_>| {
        i64::try_from(field.integer().map_err(|_| invalid)?.to_i128()).map_err(|_| invalid)
    };
    let mut value_for = |label| {
        if integer(next()?)? != label {
            return Err(invalid);
        }
        next()
    };
    let require_bytes =
        |field: general::Frame<'_>| field.as_bytes().map(|_| ()).map_err(|_| invalid);

    require_bytes(value_for(iana::KeyParameter::Kid.to_i64())?)?;
    let kty = integer(value_for(iana::KeyParameter::Kty.to_i64())?)?;
    let alg = integer(value_for(iana::KeyParameter::Alg.to_i64())?)?;
    if kty != iana::KeyType::AKP.to_i64()
        || !matches!(
            iana::Algorithm::from_i64(alg),
            Some(
                iana::Algorithm::ML_DSA_44
                    | iana::Algorithm::ML_DSA_65
                    | iana::Algorithm::ML_DSA_87
            )
        )
    {
        return Err(invalid);
    }
    require_bytes(value_for(iana::AkpKeyParameter::Pub.to_i64())?)?;
    match map.header().argument() {
        Some(4) => Ok(()),
        Some(5) => require_bytes(value_for(iana::AkpKeyParameter::Priv.to_i64())?),
        _ => Err(invalid),
    }
}
