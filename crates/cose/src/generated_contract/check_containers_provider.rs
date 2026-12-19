// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckCryptoVerificationKeyNew = fn(
    SignatureSuite,
    Zeroizing<Vec<u8>>,
    [u8; 32],
) -> Result<CryptoVerificationKey, ContainerError>;
const _: CheckCryptoVerificationKeyNew = CryptoVerificationKey::new;
