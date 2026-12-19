// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckOperationProvidersResolveSign1Key = for<'a> fn(
    &'a dyn OperationProviders,
    u64,
    CoseSignatureRegistration,
    &[u8],
) -> Option<Zeroizing<Vec<u8>>>;
const _: CheckOperationProvidersResolveSign1Key =
    |provider, handle, algorithm, kid| provider.resolve_sign1_key(handle, algorithm, kid);
type CheckOperationProvidersResolveX5chainKey =
    for<'a> fn(
        &'a dyn OperationProviders,
        u64,
        CoseSignatureRegistration,
        crate::api::contract::CoseX5ChainHeaderPlacement,
        &[Vec<u8>],
    )
        -> Result<crate::api::contract::CoseProviderCertificateResult, crate::CoseError>;
const _: CheckOperationProvidersResolveX5chainKey =
    |provider, handle, algorithm, placement, certificates| {
        provider.resolve_x5chain_key(handle, algorithm, placement, certificates)
    };
type CheckOperationProvidersMacKey =
    for<'a> fn(&'a dyn OperationProviders, u64) -> Result<&'a CoseMacKey, ContainerError>;
const _: CheckOperationProvidersMacKey = |provider, handle| provider.mac_key(handle);
type CheckOperationProvidersMacVerifier =
    for<'a> fn(
        &'a dyn OperationProviders,
        u64,
    ) -> Result<&'a dyn crate::mac0::CoseMacVerifier, ContainerError>;
const _: CheckOperationProvidersMacVerifier = |provider, handle| provider.mac_verifier(handle);
type CheckOperationProvidersIsoVerifier =
    for<'a> fn(&'a dyn OperationProviders, u64) -> Result<&'a dyn Iso18013Verifier, ContainerError>;
const _: CheckOperationProvidersIsoVerifier = |provider, handle| provider.iso_verifier(handle);
type CheckOperationProvidersVerificationKey =
    for<'a> fn(&'a dyn OperationProviders, u64) -> Result<&'a dyn VerificationKey, ContainerError>;
const _: CheckOperationProvidersVerificationKey =
    |provider, handle| provider.verification_key(handle);
type CheckOperationProvidersCertificateValidator =
    for<'a> fn(
        &'a dyn OperationProviders,
        u64,
    ) -> Result<&'a dyn CertificateValidator, ContainerError>;
const _: CheckOperationProvidersCertificateValidator =
    |provider, handle| provider.certificate_validator(handle);
type CheckOperationProvidersContainerSigner =
    for<'a> fn(&'a dyn OperationProviders, u64) -> Result<&'a dyn ContainerSigner, ContainerError>;
const _: CheckOperationProvidersContainerSigner =
    |provider, handle| provider.container_signer(handle);
type CheckOperationProvidersCoseSigner =
    for<'a> fn(&'a dyn OperationProviders, u64) -> Result<&'a dyn CoseSigner, ContainerError>;
const _: CheckOperationProvidersCoseSigner = |provider, handle| provider.cose_signer(handle);
type CheckOperationProvidersPeerKeyValidator =
    for<'a> fn(&'a dyn OperationProviders, u64) -> Result<&'a dyn PeerKeyValidator, ContainerError>;
const _: CheckOperationProvidersPeerKeyValidator =
    |provider, handle| provider.peer_key_validator(handle);
type CheckOperationProvidersAgreementKeyProvider =
    for<'a> fn(
        &'a dyn OperationProviders,
        u64,
    ) -> Result<&'a dyn AgreementKeyProvider, ContainerError>;
const _: CheckOperationProvidersAgreementKeyProvider =
    |provider, handle| provider.agreement_key_provider(handle);
