// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Enumeration;
use reallyme_cose::{
    api::contract::{CoseErrorReason as Reason, CoseSignatureAlgorithm as Registration},
    cose_key_from_slice, cose_key_signature_algorithm, cose_key_to_private_bytes,
    cose_key_to_public_bytes, CoseError,
};
use zeroize::Zeroizing;

pub(crate) const MAX_ENCODED_KEY: usize = 4096;

/// Compose the existing COSE_Key extraction operations. Only the protobuf
/// registration crosses the native boundary. In particular a combined
/// private/public key is never silently projected to its public half.
pub(crate) fn registration(encoded: &[u8]) -> Result<usize, CoseError> {
    if encoded.len() > MAX_ENCODED_KEY {
        return Err(CoseError::ResourceLimitExceeded);
    }
    let key = cose_key_from_slice(encoded)?;
    let algorithm = cose_key_signature_algorithm(&key)?.ok_or(CoseError::UnsupportedAlgorithm)?;
    let public = Zeroizing::new(cose_key_to_public_bytes(&key)?);
    if public.is_empty() {
        return Err(CoseError::MissingKeyMaterial);
    }
    match cose_key_to_private_bytes(&key) {
        Err(error) if error.reason() == Reason::KeyMissingKeyMaterial => {}
        Err(error) => return Err(error),
        Ok(_) => return Err(CoseError::InvalidKeyMaterial),
    }
    let registration = Registration::from(algorithm);
    usize::try_from(registration.to_i32()).map_err(|_| Reason::BackendInternal.into())
}
