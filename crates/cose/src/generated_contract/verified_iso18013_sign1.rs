// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

/// Native compatibility projection of the Buffa CoseIsoSign1VerifyResult contract.
pub struct VerifiedIso18013Sign1 {
    /// Projection of CoseIsoSign1VerifyResult.suite.
    pub(crate) suite: super::SignatureSuite,
    /// Projection of CoseIsoSign1VerifyResult.protected_headers.
    pub(crate) protected: zeroize::Zeroizing<Vec<u8>>,
    /// Projection of CoseIsoSign1VerifyResult.protected_kid.
    pub(crate) protected_kid: Option<zeroize::Zeroizing<Vec<u8>>>,
    /// Projection of CoseIsoSign1VerifyResult.attached_payload.
    pub(crate) payload: Option<zeroize::Zeroizing<Vec<u8>>>,
}

impl VerifiedIso18013Sign1 {
    /// Return the exact authenticated registration and validated key curve.
    #[must_use]
    pub const fn suite(&self) -> super::SignatureSuite {
        self.suite
    }
    /// Return the protected header bytes exactly as authenticated.
    #[must_use]
    pub fn protected_header_bytes(&self) -> &[u8] {
        &self.protected
    }
    /// Return only an authenticated protected key identifier, if present.
    #[must_use]
    pub fn protected_key_id(&self) -> Option<&[u8]> {
        self.protected_kid.as_ref().map(|bytes| bytes.as_slice())
    }
    /// Return the authenticated attached issuer payload. Detached roles return none.
    #[must_use]
    pub fn attached_payload(&self) -> Option<&[u8]> {
        self.payload.as_ref().map(|bytes| bytes.as_slice())
    }
}

impl zeroize::ZeroizeOnDrop for VerifiedIso18013Sign1 {}
