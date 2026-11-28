// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use ciborium::value::Value;
use p256::ecdsa::signature::Signer;
use zeroize::Zeroizing;

use super::support::{codec_parity, field, success, suite};
use crate::api::contract::{self as wire, __buffa::oneof::cose_operation_request::Operation};
use crate::containers::{
    verify_container, ContainerContent, ContainerLimits, ContainerPolicy, ContainerProfile,
    ContainerPurpose, ContainerVerifyRequest, CryptoVerificationKey, EnvelopePolicy,
    VerificationSource,
};
use crate::iso18013::{
    cose_verify_iso18013_sign1, Iso18013CryptoVerifier, Iso18013Sign1Content, Iso18013Sign1Request,
};
use crate::{CoseError, CoseSignatureAlgorithm};

pub(super) const PAYLOAD: &[u8] = b"independent ISO header profile regression";

pub(super) fn encode(value: Value) -> Result<Vec<u8>, CoseError> {
    let mut output = Vec::new();
    ciborium::ser::into_writer(&value, &mut output).map_err(|_| CoseError::Cbor)?;
    Ok(output)
}

pub(super) fn envelope(
    protected: &[u8],
    unprotected: &[u8],
    authenticator: &[u8],
) -> Result<Vec<u8>, CoseError> {
    // Append the received map verbatim: a generic re-encoder could normalize
    // the very tag/float width that this independent fixture must exercise.
    let mut encoded = vec![0x84];
    encoded.extend(encode(Value::Bytes(protected.to_vec()))?);
    encoded.extend_from_slice(unprotected);
    encoded.push(0xf6);
    encoded.extend(encode(Value::Bytes(authenticator.to_vec()))?);
    Ok(encoded)
}

pub(super) fn headers(extension: &[u8], protected: bool) -> (Vec<u8>, Vec<u8>) {
    let mut signed = vec![0xa1, 1, 0x26];
    let mut unsigned = vec![0xa0];
    let target = if protected {
        signed[0] = 0xa2;
        &mut signed
    } else {
        unsigned[0] = 0xa1;
        &mut unsigned
    };
    target.extend_from_slice(extension);
    (signed, unsigned)
}

pub(super) struct SignatureFixture {
    pub encoded: Vec<u8>,
    pub public: Vec<u8>,
}

pub(super) fn signed(protected: &[u8], unprotected: &[u8]) -> Result<SignatureFixture, CoseError> {
    // An independent signature implementation and generic CBOR encoder supply
    // the oracle; no production authentication-structure builder is reused.
    let structure = encode(Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(Vec::new()),
        Value::Bytes(PAYLOAD.to_vec()),
    ]))?;
    let mut scalar = Zeroizing::new([0; 32]);
    scalar[31] = 1;
    let signer = p256::ecdsa::SigningKey::from_slice(scalar.as_slice())
        .map_err(|_| CoseError::InvalidKeyMaterial)?;
    let signature: p256::ecdsa::Signature = signer.sign(&structure);
    Ok(SignatureFixture {
        encoded: envelope(protected, unprotected, &signature.to_bytes())?,
        public: signer
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec(),
    })
}

pub(super) fn check_sign1(
    fixture: &SignatureFixture,
    protected: &[u8],
    profile: ContainerProfile,
) -> Result<(), CoseError> {
    let selected = crate::containers::SignatureSuite::iso(
        CoseSignatureAlgorithm::Es256,
        crate::iso18013::Iso18013SignatureCurve::P256,
    )?;
    let allowed = [selected];
    let key =
        CryptoVerificationKey::new(selected, Zeroizing::new(fixture.public.clone()), [7; 32])?;
    let result = verify_container(
        ContainerVerifyRequest {
            encoded: &fixture.encoded,
            content: ContainerContent::Detached(PAYLOAD),
            external_aad: &[],
            policy: ContainerPolicy {
                profile,
                purpose: ContainerPurpose::DeviceAuthentication,
                envelope: EnvelopePolicy::Untagged,
            },
            allowed_suites: &allowed,
            limits: ContainerLimits::default(),
        },
        VerificationSource::Key(&key),
    )?;
    assert_eq!(result.protected_headers(), protected);
    assert_eq!(result.encoded(), fixture.encoded);
    let output = success(codec_parity(Operation::ContainerVerify(Box::new(
        wire::CoseContainerVerifyRequest {
            encoded: fixture.encoded.clone().into(),
            content_mode: wire::CoseContentMode::Detached.into(),
            detached_payload: PAYLOAD.to_vec().into(),
            external_aad: Default::default(),
            policy: field(wire::CoseContainerPolicy {
                profile: wire::CoseContainerProfile::from(profile).into(),
                purpose: wire::CoseContainerPurpose::DeviceAuthentication.into(),
                envelope: wire::CoseEnvelopePolicy::Untagged.into(),
            }),
            allowed_suites: vec![suite(-7, 1)?].into(),
            key_source: wire::CoseKeySource::Direct.into(),
            key: field(wire::CoseWorkingKey {
                suite: field(suite(-7, 1)?),
                public_key: fixture.public.clone().into(),
                context_id: vec![7; 32].into(),
            }),
            capability: Default::default(),
            limits: Default::default(),
        },
    )))?);
    let wire::__buffa::oneof::cose_operation_result::Result::ContainerVerify(output) = &output
    else {
        return Err(CoseError::InvalidFormat);
    };
    assert_eq!(output.protected_headers, protected);
    assert_eq!(output.encoded, fixture.encoded);
    if profile == ContainerProfile::Iso2021 {
        let verifier =
            Iso18013CryptoVerifier::new(selected, Zeroizing::new(fixture.public.clone()))?;
        let output = cose_verify_iso18013_sign1(
            Iso18013Sign1Request {
                encoded: &fixture.encoded,
                content: Iso18013Sign1Content::DeviceDetached(PAYLOAD),
                allowed_suites: &allowed,
                limits: ContainerLimits::default(),
            },
            &verifier,
        )?;
        assert_eq!(output.protected_header_bytes(), protected);
        let output = success(codec_parity(Operation::IsoSign1Verify(Box::new(
            wire::CoseIsoSign1VerifyRequest {
                encoded: fixture.encoded.clone().into(),
                content: wire::CoseIsoSign1Content::DeviceDetached.into(),
                detached_payload: PAYLOAD.to_vec().into(),
                allowed_suites: vec![suite(-7, 1)?].into(),
                key_suite: field(suite(-7, 1)?),
                public_key: fixture.public.clone().into(),
                public_key_is_cose: false,
                key_source: wire::CoseKeySource::Direct.into(),
                capability: Default::default(),
                limits: Default::default(),
            },
        )))?);
        let wire::__buffa::oneof::cose_operation_result::Result::IsoSign1Verify(output) = &output
        else {
            return Err(CoseError::InvalidFormat);
        };
        assert_eq!(output.protected_headers, protected);
    }
    Ok(())
}
