// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

/// Native compatibility projection of the Buffa CoseContainerVerifyResult contract.
pub struct VerifiedContainer {
    /// Projection of CoseContainerVerifyResult.policy.
    pub(crate) policy: super::ContainerPolicy,
    /// Projection of CoseContainerVerifyResult.key.suite.
    pub(crate) suite: super::SignatureSuite,
    /// Projection of CoseContainerVerifyResult.chain_placement, protected_thumbprint, end_entity_integrity.
    pub(crate) provenance: super::HeaderProvenance,
    /// Projection of CoseContainerVerifyResult.encoded.
    pub(crate) encoded: zeroize::Zeroizing<Vec<u8>>,
    /// Projection of CoseContainerVerifyResult.protected_headers.
    pub(crate) protected: zeroize::Zeroizing<Vec<u8>>,
    /// Projection of CoseContainerVerifyResult.unprotected_headers.
    pub(crate) unprotected: zeroize::Zeroizing<Vec<u8>>,
    /// Projection of CoseContainerVerifyResult.payload.
    pub(crate) payload: zeroize::Zeroizing<Vec<u8>>,
    /// Projection of CoseContainerVerifyResult.key.public_key.
    pub(crate) public_key: zeroize::Zeroizing<Vec<u8>>,
    /// Projection of CoseContainerVerifyResult.key.context_id.
    pub(crate) context: zeroize::Zeroizing<[u8; 32]>,
    /// Projection of CoseContainerVerifyResult.certificate_sha256.
    pub(crate) certificate_digest: Option<zeroize::Zeroizing<[u8; 32]>>,
}

impl VerifiedContainer {
    /// Selected baseline, purpose and envelope contract.
    #[must_use]
    pub const fn policy(&self) -> super::ContainerPolicy {
        self.policy
    }
    /// Actual effective key's exact suite.
    #[must_use]
    pub const fn suite(&self) -> super::SignatureSuite {
        self.suite
    }
    /// Explicit placement and end-entity integrity provenance.
    #[must_use]
    pub const fn provenance(&self) -> super::HeaderProvenance {
        self.provenance
    }
    /// Exact original complete envelope.
    #[must_use]
    pub fn encoded(&self) -> &[u8] {
        &self.encoded
    }
    /// Exact protected-header bytes authenticated in Sig_structure.
    #[must_use]
    pub fn protected_headers(&self) -> &[u8] {
        &self.protected
    }
    /// Exact unprotected map, including bounded unknown noncritical headers. This span itself is not authenticated by the signature.
    #[must_use]
    pub fn unprotected_headers(&self) -> &[u8] {
        &self.unprotected
    }
    /// Exact authenticated attached or caller-supplied detached payload.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
    /// Actual validated public key used by the verification capability.
    #[must_use]
    pub fn verification_public_key(&self) -> &[u8] {
        &self.public_key
    }
    /// Actual external verification context supplied by the capability.
    #[must_use]
    pub fn verification_context(&self) -> &[u8; 32] {
        &self.context
    }
    /// SHA-256 of the exact certificate selected by the certificate boundary.
    #[must_use]
    pub fn selected_certificate_sha256(&self) -> Option<&[u8; 32]> {
        self.certificate_digest.as_deref()
    }
}

impl zeroize::ZeroizeOnDrop for VerifiedContainer {}
