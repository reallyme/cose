// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckContainerSignerVerificationKey =
    for<'a> fn(&'a dyn ContainerSigner) -> &'a dyn VerificationKey;
const _: CheckContainerSignerVerificationKey = |provider| provider.verification_key();
type CheckContainerSignerInputMode = for<'a> fn(&'a dyn ContainerSigner) -> SigningMode;
const _: CheckContainerSignerInputMode = |provider| provider.input_mode();
type CheckContainerSignerSignatureEncoding =
    for<'a> fn(&'a dyn ContainerSigner) -> SignatureEncoding;
const _: CheckContainerSignerSignatureEncoding = |provider| provider.signature_encoding();
type CheckContainerSignerSign = for<'a> fn(
    &'a dyn ContainerSigner,
    SigningInput<'_>,
) -> Result<Zeroizing<Vec<u8>>, ContainerError>;
const _: CheckContainerSignerSign = |provider, input| provider.sign(input);
