// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckVerificationKeySuite = for<'a> fn(&'a dyn VerificationKey) -> SignatureSuite;
const _: CheckVerificationKeySuite = |provider| provider.suite();
type CheckVerificationKeyPublicKey = for<'a> fn(&'a dyn VerificationKey) -> &'a [u8];
const _: CheckVerificationKeyPublicKey = |provider| provider.public_key();
type CheckVerificationKeyContextId = for<'a> fn(&'a dyn VerificationKey) -> &'a [u8; 32];
const _: CheckVerificationKeyContextId = |provider| provider.context_id();
type CheckVerificationKeyVerify =
    for<'a> fn(&'a dyn VerificationKey, &[u8], &[u8]) -> Result<(), ContainerError>;
const _: CheckVerificationKeyVerify =
    |provider, message, signature| provider.verify(message, signature);
