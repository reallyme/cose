// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{EnumValue, Enumeration};
use reallyme_cose::api::contract::{
    CoseErrorReason, CoseNamedCurve, CoseSignatureAlgorithm as Registration, CoseSignatureEncoding,
};
use reallyme_cose::{
    cose_key_from_signature_public_bytes, derive_kid_from_cose_key_public, CoseError,
    CoseSignatureAlgorithm,
};
use reallyme_crypto::ml_dsa_44::{ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN};
use reallyme_crypto::ml_dsa_65::{ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN};
use reallyme_crypto::ml_dsa_87::{ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN};
use zeroize::Zeroizing;

const UNCOMPRESSED_SEC1_PREFIX: u8 = 0x04;
const ES256_PUBLIC_BYTES: usize = 65;
pub(crate) const MAX_ES256_DER_BYTES: usize = 72;
const ES256_WIRE_SIGNATURE_BYTES: usize = 64;
pub(crate) const KEY_ID_BYTES: usize = 32;

// The selectors come from the generated contract. This adapter admits only
// suites for which it can provision bounded key and signature buffers.
#[derive(Clone, Copy)]
pub(crate) struct Suite {
    algorithm: CoseSignatureAlgorithm,
    pub(crate) public_bytes: usize,
    pub(crate) wire_signature_bytes: usize,
}

impl Suite {
    pub(crate) const ES256: Self = Self {
        algorithm: CoseSignatureAlgorithm::Es256,
        public_bytes: ES256_PUBLIC_BYTES,
        wire_signature_bytes: ES256_WIRE_SIGNATURE_BYTES,
    };

    pub(crate) fn from_wire(number: i32) -> Result<Self, CoseError> {
        let registration =
            Registration::from_i32(number).ok_or(CoseErrorReason::CommonInvalidParameter)?;
        let algorithm = CoseSignatureAlgorithm::try_from(EnumValue::from(registration))?;
        let (public_bytes, wire_signature_bytes) = match algorithm {
            CoseSignatureAlgorithm::Es256 => return Ok(Self::ES256),
            CoseSignatureAlgorithm::MlDsa44 => (ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN),
            CoseSignatureAlgorithm::MlDsa65 => (ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN),
            CoseSignatureAlgorithm::MlDsa87 => (ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN),
            _ => return Err(CoseError::UnsupportedAlgorithm),
        };
        Ok(Self {
            algorithm,
            public_bytes,
            wire_signature_bytes,
        })
    }

    pub(crate) fn registration(self) -> Registration {
        self.algorithm.into()
    }

    pub(crate) fn is_es256(self) -> bool {
        self.algorithm == CoseSignatureAlgorithm::Es256
    }

    pub(crate) fn check_signature(self, signature: &[u8]) -> Result<(), CoseError> {
        if self.is_es256() {
            if signature.is_empty() || signature.len() > MAX_ES256_DER_BYTES {
                return Err(CoseError::InvalidSignatureEncoding);
            }
        } else if signature.len() != self.wire_signature_bytes {
            return Err(CoseError::InvalidSignatureEncoding);
        }
        Ok(())
    }

    pub(crate) fn verify_callback_signature(
        self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CoseError> {
        self.check_signature(signature)?;
        reallyme_crypto::dispatch::verify(
            self.algorithm.crypto_algorithm()?,
            public_key,
            message,
            signature,
        )
        .map_err(|_| CoseError::InvalidSignature)
    }

    pub(crate) fn callback_signature_bytes(self) -> usize {
        if self.is_es256() {
            MAX_ES256_DER_BYTES
        } else {
            self.wire_signature_bytes
        }
    }

    pub(crate) fn curve(self) -> CoseNamedCurve {
        if self.is_es256() {
            CoseNamedCurve::P256
        } else {
            CoseNamedCurve::Unspecified
        }
    }

    pub(crate) fn encoding(self) -> CoseSignatureEncoding {
        if self.is_es256() {
            CoseSignatureEncoding::EcdsaDer
        } else {
            CoseSignatureEncoding::CoseNative
        }
    }

    pub(crate) fn validate_public_key(self, public_key: &[u8]) -> Result<(), CoseError> {
        if public_key.len() != self.public_bytes
            || (self.is_es256() && public_key.first() != Some(&UNCOMPRESSED_SEC1_PREFIX))
        {
            return Err(CoseError::InvalidKeyMaterial);
        }
        Ok(())
    }

    pub(crate) fn derive_kid(self, public_key: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoseError> {
        self.validate_public_key(public_key)?;
        let cose_key = cose_key_from_signature_public_bytes(self.algorithm, public_key)?;
        derive_kid_from_cose_key_public(&cose_key)
    }
}
