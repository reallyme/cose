// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

//! Resource limits shared by COSE byte-boundary APIs.

mod normalize_limits;
mod profile;
mod validate;
mod validate_key_input;
pub(crate) use validate_key_input::validate_key_input;
#[cfg(feature = "cose-crypto")]
mod validate_media_type;
#[cfg(feature = "cose-crypto")]
pub(crate) use validate_media_type::valid_media_type;

#[cfg(test)]
mod validate_tests;

pub use profile::{
    MAX_COSE_ENCRYPT_BYTES, MAX_COSE_KEY_BYTES, MAX_COSE_MAC0_BYTES, MAX_COSE_SIGN1_BYTES,
    MAX_COSE_SIGN1_ENCODED_BYTES, MAX_COSE_X5CHAIN_CERTIFICATES,
    MAX_COSE_X5CHAIN_CERTIFICATE_BYTES, MAX_COSE_X5CHAIN_TOTAL_BYTES, MAX_DETACHED_PAYLOAD_BYTES,
    MAX_MAC0_EXTERNAL_AAD_BYTES,
};

pub(crate) use normalize_limits::normalize_byte_limits;
pub(crate) use profile::validate_cose_key_bytes;
pub(crate) use profile::{native_limit, portable_limit};

#[cfg(feature = "cose-crypto")]
pub(crate) use profile::{
    check_sign1_limit, validate_cose_encrypt_bytes, validate_cose_sign1_bytes_with_limit,
    validate_detached_payload_with_limit, validate_iso_cose_key_bytes, validate_iso_sign1,
    validate_mac0_profile, validate_protected_header_bytes, validate_protected_profile,
};
