// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

/// Native compatibility projection of the Buffa CoseMac0VerifyResult contract.
pub struct VerifiedDetachedCoseMac0 {
    /// Projection of CoseMac0VerifyResult.algorithm.
    pub(crate) algorithm: super::CoseMacAlgorithm,
    /// Projection of CoseMac0VerifyResult.protected_headers.
    pub(crate) protected_bytes: zeroize::Zeroizing<Vec<u8>>,
    /// Projection of CoseMac0VerifyResult.protected_kid.
    pub(crate) protected_kid: Option<zeroize::Zeroizing<Vec<u8>>>,
}

impl VerifiedDetachedCoseMac0 {
    /// Return the authenticated, exact COSE registration.
    #[must_use]
    pub const fn algorithm(&self) -> super::CoseMacAlgorithm {
        self.algorithm
    }
    /// Return the authenticated protected header byte string without re-encoding.
    #[must_use]
    pub fn protected_header_bytes(&self) -> &[u8] {
        &self.protected_bytes
    }
    /// Return only an authenticated protected `kid`, if present.
    #[must_use]
    pub fn protected_key_id(&self) -> Option<&[u8]> {
        self.protected_kid.as_ref().map(|bytes| bytes.as_slice())
    }
}

impl zeroize::ZeroizeOnDrop for VerifiedDetachedCoseMac0 {}
