// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::provider_support::{sign_request, Fault, Port};
use super::support::{field, reason, request, success};
use crate::api::{self, contract as wire};
use crate::CoseError;
use wire::{cose_operation_request::Operation, cose_operation_result::Result as Branch};

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[test]
fn generated_provider_failures_remain_fixed_and_do_not_release_partial_results(
) -> Result<(), CoseError> {
    for (fault, expected) in [
        (Fault::WrongResult, wire::CoseErrorReason::BackendInternal),
        (
            Fault::UnknownResponse,
            wire::CoseErrorReason::CommonMalformedProtobuf,
        ),
        (
            Fault::Unavailable,
            wire::CoseErrorReason::ProviderUnavailable,
        ),
        (
            Fault::CorruptSignature,
            wire::CoseErrorReason::Sign1InvalidSignature,
        ),
        (
            Fault::WrongHash,
            wire::CoseErrorReason::ContainerSigningInput,
        ),
        (
            Fault::WrongEncoding,
            wire::CoseErrorReason::Sign1InvalidSignatureEncoding,
        ),
        (
            Fault::OversizedKey,
            wire::CoseErrorReason::CommonResourceLimitExceeded,
        ),
        (
            Fault::VerifierContext,
            wire::CoseErrorReason::KeyAlgorithmMismatch,
        ),
        (
            Fault::VerifierPublicKey,
            wire::CoseErrorReason::KeyAlgorithmMismatch,
        ),
        (
            Fault::VerifierSuite,
            wire::CoseErrorReason::KeyAlgorithmMismatch,
        ),
    ] {
        let mut port = Port::new(-8)?;
        port.fault = fault;
        let response = api::execute_with_provider_transport(
            request(Operation::ContainerSign(Box::new(sign_request(-8)?))),
            &port,
        );
        assert_eq!(reason(&response), expected);
    }
    Ok(())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[test]
fn generated_provider_rejects_double_hash_and_invalid_capability_roles() -> Result<(), CoseError> {
    let mut port = Port::new(-7)?;
    port.prehash = true;
    port.fault = Fault::DoubleHash;
    assert_eq!(
        reason(&api::execute_with_provider_transport(
            request(Operation::ContainerSign(Box::new(sign_request(-7)?))),
            &port
        )),
        wire::CoseErrorReason::Sign1InvalidSignature
    );
    let port = Port::new(-8)?;
    let mut input = sign_request(-8)?;
    input.capability = super::support::capability(1, wire::CoseProviderKind::MacVerifier);
    assert_eq!(
        reason(&api::execute_with_provider_transport(
            request(Operation::ContainerSign(Box::new(input))),
            &port
        )),
        wire::CoseErrorReason::CommonInvalidParameter
    );
    assert_eq!(port.calls.get(), 0);
    let mut port = Port::new(-8)?;
    port.registry.capabilities = core::mem::take(&mut port.registry.capabilities)
        .into_iter()
        .filter(|capability| capability.kind != wire::CoseProviderKind::VerificationKey)
        .collect();
    assert_eq!(
        reason(&api::execute_with_provider_transport(
            request(Operation::ContainerSign(Box::new(sign_request(-8)?))),
            &port
        )),
        wire::CoseErrorReason::ProviderUnavailable
    );
    assert_eq!(port.signatures.get(), 0);
    Ok(())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[test]
fn generated_provider_registry_bounds_duplicates_and_authorization_fail_before_callbacks(
) -> Result<(), CoseError> {
    let mut port = Port::new(-8)?;
    port.registry.capabilities.clear();
    assert_eq!(
        reason(&api::execute_with_provider_transport(
            request(Operation::ContainerSign(Box::new(sign_request(-8)?))),
            &port
        )),
        wire::CoseErrorReason::ProviderUnavailable
    );
    assert_eq!(port.calls.get(), 0);
    port.registry.capabilities = vec![
        wire::CoseProviderCapability {
            handle: 1,
            kind: wire::CoseProviderKind::Signer.into(),
        };
        2
    ]
    .into();
    assert_eq!(
        reason(&api::execute_with_provider_transport(
            request(Operation::ContainerSign(Box::new(sign_request(-8)?))),
            &port
        )),
        wire::CoseErrorReason::CommonInvalidParameter
    );
    while port.registry.capabilities.len() < 33 {
        port.registry
            .capabilities
            .push(wire::CoseProviderCapability::default());
    }
    assert_eq!(
        reason(&api::execute_with_provider_transport(
            request(Operation::ContainerSign(Box::new(sign_request(-8)?))),
            &port
        )),
        wire::CoseErrorReason::CommonResourceLimitExceeded
    );
    assert_eq!(port.calls.get(), 0);
    Ok(())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[test]
fn canonical_policy_has_one_allowlist_and_explicit_empty_denial() -> Result<(), CoseError> {
    let policy = crate::CosePolicy::new().with_allowed_algorithms([crate::Algorithm::P256])?;
    assert_eq!(
        policy.contract().allowed_algorithms,
        vec![
            buffa::EnumValue::from(wire::CoseSignatureAlgorithm::Es256),
            wire::CoseSignatureAlgorithm::Esp256.into()
        ]
        .into()
    );
    let restored = crate::CosePolicy::from_contract(policy.contract().clone())?;
    assert_eq!(restored.contract(), policy.contract());
    let (public, private) = reallyme_crypto::dispatch::generate_keypair(crate::Algorithm::Ed25519)
        .map_err(|_| CoseError::Crypto)?;
    let encoded = crate::cose_sign1(crate::Algorithm::Ed25519, b"policy", &private, None)?;
    let mut verify = wire::CoseSign1VerifyRequest::default();
    verify.cose_sign1 = encoded.to_vec().into();
    verify.public_key = public.into();
    verify.public_key_algorithm = wire::CoseSignatureAlgorithm::Ed25519.into();
    let input = wire::CoseSign1VerifyProfileRequest {
        request: field(verify),
        policy: field(wire::CoseVerificationPolicy::default()),
        detached: false,
        detached_payload: Vec::new().into(),
        allow_unprotected_x5chain: false,
        capability: Default::default(),
    };
    assert_eq!(
        reason(&api::execute(request(Operation::Sign1VerifyProfile(
            Box::new(input.clone())
        )))),
        wire::CoseErrorReason::CommonUnsupportedAlgorithm
    );
    let mut allowed = input;
    allowed
        .policy
        .as_option_mut()
        .ok_or(CoseError::InvalidFormat)?
        .allowed_algorithms
        .push(wire::CoseSignatureAlgorithm::Ed25519.into());
    let Branch::Sign1VerifyProfile(output) = &mut success(api::execute(request(
        Operation::Sign1VerifyProfile(Box::new(allowed)),
    ))) else {
        return Err(CoseError::InvalidFormat);
    };
    assert_eq!(output.payload, b"policy");
    Ok(())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[test]
fn mac0_provider_registry_error_preserves_primitive_branch_and_reason() -> Result<(), CoseError> {
    struct InvalidRegistry(wire::CoseProviderRegistry);
    impl api::ProviderTransport for InvalidRegistry {
        fn registry(&self) -> &wire::CoseProviderRegistry {
            &self.0
        }
        fn call(&self, _request: wire::CoseProviderCallRequest) -> wire::CoseProviderCallResponse {
            wire::CoseProviderCallResponse::default()
        }
    }
    let bad_cap = wire::CoseProviderCapability {
        handle: 0,
        kind: wire::CoseProviderKind::MacVerifier.into(),
    };
    let transport = InvalidRegistry(wire::CoseProviderRegistry {
        capabilities: vec![bad_cap].into(),
    });
    let mut mac0 = wire::CoseMac0VerifyRequest::default();
    mac0.profile = wire::CoseContainerProfile::IsoEdition2Dis.into();
    mac0.key_source = wire::CoseKeySource::Provider.into();
    mac0.key_algorithm = wire::CoseMacAlgorithm::Hmac256256.into();
    mac0.allowed_algorithms = vec![wire::CoseMacAlgorithm::Hmac256256.into()].into();
    mac0.capability = field(wire::CoseProviderCapability {
        handle: 1,
        kind: wire::CoseProviderKind::MacVerifier.into(),
    });
    let response = api::execute_with_provider_transport(
        request(Operation::Mac0VerifyDetached(Box::new(mac0))),
        &transport,
    );
    assert!(matches!(
        response.outcome,
        Some(wire::cose_operation_response_v2::Outcome::Error(ref err))
            if matches!(
                err.error,
                Some(wire::cose_error::Error::Primitive(ref primitive))
                    if primitive.reason == wire::CoseErrorReason::CommonInvalidParameter
            )
    ));
    Ok(())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[test]
fn session_rejects_mismatched_handle_reuse_in_same_slot() -> Result<(), CoseError> {
    use crate::operation_contract::provider_transport::Session;
    use crate::operation_contract::providers::OperationProviders;

    let port = Port::new(-8)?;
    let session = Session::new(&port);

    assert!(session.certificate_validator(1).is_ok());
    assert!(session.certificate_validator(1).is_ok());
    let mismatch = session.certificate_validator(2);
    assert_eq!(
        mismatch.err().map(CoseError::reason),
        Some(wire::CoseErrorReason::BackendInternal)
    );

    assert!(session.peer_key_validator(10).is_ok());
    assert!(session.agreement_key_provider(10).is_ok());
    let point_mismatch = session.agreement_key_provider(11);
    assert_eq!(
        point_mismatch.err().map(CoseError::reason),
        Some(wire::CoseErrorReason::BackendInternal)
    );
    Ok(())
}
