// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

const _: fn(CoseSignatureAlgorithm) -> Result<Algorithm, CoseError> =
    CoseSignatureAlgorithm::crypto_algorithm;
const _: fn(CoseSignatureAlgorithm) -> bool = CoseSignatureAlgorithm::is_iso;
#[cfg(feature = "cose-crypto")]
const _: fn(CoseSignatureAlgorithm) -> Option<crate::iso18013::Iso18013EcdsaHash> =
    CoseSignatureAlgorithm::ecdsa_hash;
