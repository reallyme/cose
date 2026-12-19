// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

//! COSE_Key encoding, extraction, and key identifier derivation.

/// Explicit public agreement keys, separate from signing construction/validation.
#[cfg(feature = "cose-crypto")]
pub use crate::containers::{
    AgreementEc2EncodingPolicy, AgreementKey, AgreementKeyPolicy, AgreementKeyProvider,
    CryptoAgreementKeyProvider,
};

mod akp;
pub(crate) mod convert;
pub(crate) mod derive_kid;
pub(crate) mod ec;
pub(crate) mod encode_public;
mod encoding;
mod facade;
#[cfg(feature = "cose-crypto")]
pub(crate) mod map_algorithm;
mod owned;
mod parse;
pub(crate) mod profile;
#[cfg(feature = "cose-crypto")]
mod reject_weak_public_key;
mod validate_material;
#[cfg(feature = "cose-crypto")]
pub(crate) use reject_weak_public_key::reject_weak_public_key;
#[cfg(feature = "cose-crypto")]
pub(crate) use validate_material::validate_public_key;

pub use derive_kid::derive_kid_from_cose_key_public;
#[cfg(feature = "cose-crypto")]
pub(crate) use derive_kid::derive_kid_from_ml_kem_public_key;
pub use encoding::CoseEc2PointEncoding;
pub use facade::{
    cose_key_from_private_bytes, cose_key_from_public_bytes,
    cose_key_from_public_bytes_with_encoding, cose_key_from_signature_private_bytes,
    cose_key_from_signature_public_bytes, cose_key_from_signature_public_bytes_with_encoding,
    cose_key_to_private_bytes, cose_key_to_public_bytes, cose_key_to_public_vec, cose_key_to_vec,
};
pub use owned::CoseKey;
pub use parse::cose_key_from_slice;
#[cfg(feature = "wire")]
pub(crate) use parse::{parse_cose_key, CoseKeyParseInput, CoseKeyParseOutput};
pub use profile::cose_key_signature_algorithm;

#[cfg(test)]
#[cfg(feature = "cose-crypto")]
mod parse_differential_tests;
#[cfg(test)]
mod parse_tests;
