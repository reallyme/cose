// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

/// Native compatibility projection of the Buffa CosePeerKeyResult contract.
pub struct InspectedPeerKey {
    /// Projection of CosePeerKeyResult.cose_key.
    pub(crate) original: zeroize::Zeroizing<Vec<u8>>,
    /// Projection of CosePeerKeyResult.public_key.
    pub(crate) material: zeroize::Zeroizing<Vec<u8>>,
    /// Projection of CosePeerKeyResult.curve.
    pub(crate) curve: super::CoseCurve,
    /// Projection of CosePeerKeyResult.purpose, signature_suite.
    pub(crate) usage: super::PeerKeyUsage,
    /// Projection of CosePeerKeyResult.point_encoding.
    pub(crate) encoding: super::CosePointEncoding,
}

impl InspectedPeerKey {
    /// Exact received COSE_Key bytes, including the original point representation.
    #[must_use]
    pub fn original_cose_key(&self) -> &[u8] {
        &self.original
    }
    /// SEC1 or OKP public material. Point validity is not established yet.
    #[must_use]
    pub fn public_material(&self) -> &[u8] {
        &self.material
    }
    /// Exact named curve.
    #[must_use]
    pub const fn curve(&self) -> super::CoseCurve {
        self.curve
    }
    /// Intended operation for the inspected peer key.
    #[must_use]
    pub const fn usage(&self) -> super::PeerKeyUsage {
        self.usage
    }
    /// Received point encoding. The reader applies EReaderKey/EDeviceKey policy.
    #[must_use]
    pub const fn point_encoding(&self) -> super::CosePointEncoding {
        self.encoding
    }
}

impl zeroize::ZeroizeOnDrop for InspectedPeerKey {}
