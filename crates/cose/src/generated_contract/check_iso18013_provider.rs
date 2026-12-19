// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckIso18013CryptoVerifierNew =
    fn(Iso18013SignatureSuite, Zeroizing<Vec<u8>>) -> Result<Iso18013CryptoVerifier, CoseError>;
const _: CheckIso18013CryptoVerifierNew = Iso18013CryptoVerifier::new;
type CheckIso18013CryptoVerifierFromCoseKey =
    fn(Iso18013SignatureSuite, &[u8]) -> Result<Iso18013CryptoVerifier, CoseError>;
const _: CheckIso18013CryptoVerifierFromCoseKey = Iso18013CryptoVerifier::from_cose_key;
