// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

/// Native compatibility projection of the Buffa CoseProviderCertificateResult contract.
pub struct CertificateSelection<'a> {
    /// Projection of CoseProviderCertificateResult.key.
    pub key: &'a dyn crate::containers::VerificationKey,
    /// Projection of CoseProviderCertificateResult.end_entity_der.
    pub end_entity_der: &'a [u8],
}
