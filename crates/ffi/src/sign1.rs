// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::suite::{Suite, MAX_ES256_DER_BYTES};
use buffa::MessageField;
use reallyme_codec::cbor::general::{frame_exact, LengthPolicy, Limits, MajorType};
use reallyme_cose::api::contract::{
    self, cose_error::Error, cose_operation_request::Operation,
    cose_operation_response_v2::Outcome, cose_operation_result::Result as ResultBranch,
    cose_provider_call_request::Call, cose_provider_call_response::Outcome as ProviderOutcome,
    cose_provider_call_result::Result as ProviderResult, cose_provider_description::Description,
    cose_signing_input::Input, CoseErrorReason as Reason,
};
use reallyme_cose::api::{execute, execute_with_provider_transport, ProviderTransport};
use reallyme_cose::CoseError;
use reallyme_crypto::operations::signature::{
    normalize_p256_ecdsa_der_low_s, normalize_p256_ecdsa_jose_low_s,
};
use zeroize::Zeroizing;

pub(crate) const MAX_ENVELOPE: usize = 65_536;
pub(crate) const MAX_KID: usize = 64;
pub(crate) const MAX_AAD: usize = 65_536;
// Covers a tagged envelope, 64-byte kid and all CBOR framing, excluding the signature body.
const ENVELOPE_METADATA_BYTES: usize = 96;
const SIGNER_HANDLE: u64 = 1;
const SIGN1_SIGNATURE_INDEX: usize = 3;
// Match admission of the authenticated envelope, including empty containers at depth 32.
const MAX_OPEN_CONTAINERS: usize = 33;
const MAX_COLLECTION_ENTRIES: usize = 1_024;

#[derive(Clone, Copy)]
pub(crate) struct VerificationChecks {
    pub(crate) require_untagged: bool,
    pub(crate) require_low_s: bool,
}

pub(crate) struct Bytes<'a> {
    pub(crate) content: &'a [u8],
    pub(crate) aad: &'a [u8],
    pub(crate) public_key: &'a [u8],
    pub(crate) kid: &'a [u8],
}

impl Bytes<'_> {
    pub(crate) fn validate(&self, suite: Suite, max_content: usize) -> Result<(), CoseError> {
        if self.content.len() > max_content || self.aad.len() > MAX_AAD || self.kid.len() > MAX_KID
        {
            return Err(CoseError::ResourceLimitExceeded);
        }
        if self.kid.is_empty() {
            return Err(Reason::CommonInvalidParameter.into());
        }
        suite.validate_public_key(self.public_key)
    }
}

pub(crate) fn max_payload(suite: Suite) -> Result<usize, CoseError> {
    MAX_ENVELOPE
        .checked_sub(suite.wire_signature_bytes)
        .and_then(|available| available.checked_sub(ENVELOPE_METADATA_BYTES))
        .ok_or(CoseError::ResourceLimitExceeded)
}

pub(crate) fn sign_capacity(suite: Suite, payload_len: usize) -> Result<usize, CoseError> {
    max_payload(suite)?
        .checked_sub(payload_len)
        .and_then(|unused| MAX_ENVELOPE.checked_sub(unused))
        .ok_or(CoseError::ResourceLimitExceeded)
}

pub(crate) fn sign(
    suite: Suite,
    bytes: Bytes<'_>,
    tag: bool,
    signer: impl FnOnce(&[u8]) -> Result<Zeroizing<Vec<u8>>, CoseError>,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    bytes.validate(suite, max_payload(suite)?)?;
    let public_key = bytes.public_key;
    let kid = bytes.kid;
    let transport = Signer {
        registry: contract::CoseProviderRegistry {
            capabilities: vec![capability()].into(),
        },
        suite,
        public_key,
        signer: std::cell::Cell::new(Some(signer)),
    };
    let request = contract::CoseSign1CreateProfileRequest {
        request: MessageField::some(contract::CoseSign1CreateRequest {
            algorithm: suite.registration().into(),
            payload: bytes.content.to_vec().into(),
            kid: Some(kid.to_vec().into()),
            external_aad: bytes.aad.to_vec().into(),
            private_key: Default::default(),
            options: MessageField::some(contract::CoseSign1Options {
                tag,
                max_cose_sign1_bytes: 0,
                x5chain: Default::default(),
                x5chain_header_placement: Default::default(),
                protected_type: Default::default(),
                limits: Default::default(),
            }),
        }),
        capability: MessageField::some(capability()),
        protected_type: Default::default(),
    };
    let result = execute_with_provider_transport(
        contract::CoseOperationRequest {
            operation: Some(Operation::Sign1CreateProfile(Box::new(request))),
        },
        &transport,
    );
    match &mut result_branch(result)? {
        ResultBranch::Sign1CreateProfile(value) => {
            Ok(core::mem::take(&mut value.cose_sign1).into_zeroizing())
        }
        _ => Err(Reason::BackendInternal.into()),
    }
}

pub(crate) fn verify(
    suite: Suite,
    bytes: Bytes<'_>,
    policy: VerificationChecks,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    bytes.validate(suite, MAX_ENVELOPE)?;
    let request = contract::CoseSign1VerifyRequest {
        cose_sign1: bytes.content.to_vec().into(),
        public_key: bytes.public_key.to_vec().into(),
        expected_kid: bytes.kid.to_vec().into(),
        public_key_algorithm: suite.registration().into(),
        require_kid: true,
        allowed_algorithms: vec![suite.registration().into()].into(),
        external_aad: bytes.aad.to_vec().into(),
        max_cose_sign1_bytes: 0,
        max_detached_payload_bytes: 0,
        require_tagged_sign1: false,
        expected_type: Default::default(),
    };
    match &mut result_branch(execute(contract::CoseOperationRequest {
        operation: Some(Operation::Sign1Verify(Box::new(request))),
    }))? {
        ResultBranch::Sign1Verify(value) => {
            policy.check_received(suite, bytes.content)?;
            Ok(core::mem::take(&mut value.payload).into_zeroizing())
        }
        _ => Err(Reason::BackendInternal.into()),
    }
}

pub(crate) fn normalize_der(signature: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    if signature.is_empty() || signature.len() > MAX_ES256_DER_BYTES {
        return Err(CoseError::InvalidSignatureEncoding);
    }
    normalize_p256_ecdsa_der_low_s(signature)
        .map(Zeroizing::new)
        .map_err(|_| CoseError::InvalidSignatureEncoding)
}

impl VerificationChecks {
    pub(crate) fn check_received(self, suite: Suite, encoded: &[u8]) -> Result<(), CoseError> {
        // Only ES256 signatures have an S component. Keep both ABI paths from
        // applying a P-256 encoding check to a different signature family.
        let require_low_s = self.require_low_s && suite.is_es256();
        if !self.require_untagged && !require_low_s {
            return Ok(());
        }
        // Inspect the received bytes without re-encoding protected headers.
        // This profile check alone never authenticates a payload. Both adapters
        // also require the generated verification operation to succeed.
        let limits = Limits::default()
            .with_depth(MAX_OPEN_CONTAINERS)
            .and_then(|limits| limits.with_entries(MAX_COLLECTION_ENTRIES))
            .map_err(|_| CoseError::ResourceLimitExceeded)?;
        let mut envelope = frame_exact(encoded, limits, LengthPolicy::DefiniteOnly)
            .map_err(|_| CoseError::InvalidFormat)?;
        if envelope.header().major_type() == MajorType::Tag {
            if envelope.header().argument() != Some(18) {
                return Err(CoseError::UnexpectedCborTag);
            }
            if self.require_untagged {
                return Err(CoseError::InvalidFormat);
            }
            envelope = envelope
                .children()
                .map_err(|_| CoseError::InvalidFormat)?
                .next()
                .ok_or(CoseError::InvalidFormat)?
                .map_err(|_| CoseError::InvalidFormat)?;
        }
        if envelope.header().major_type() != MajorType::Array
            || envelope.header().argument() != Some(4)
        {
            return Err(CoseError::InvalidFormat);
        }
        if require_low_s {
            let signature = envelope
                .children()
                .map_err(|_| CoseError::InvalidFormat)?
                .nth(SIGN1_SIGNATURE_INDEX)
                .ok_or(CoseError::InvalidFormat)?
                .and_then(|frame| frame.as_bytes())
                .map_err(|_| CoseError::InvalidSignatureEncoding)?;
            let canonical = Zeroizing::new(
                normalize_p256_ecdsa_jose_low_s(signature)
                    .map_err(|_| CoseError::InvalidSignatureEncoding)?,
            );
            if !reallyme_crypto::operations::constant_time::equal(signature, canonical.as_slice()) {
                return Err(CoseError::InvalidSignature);
            }
        }
        Ok(())
    }
}

pub(crate) fn result_branch(
    mut response: contract::CoseOperationResponseV2,
) -> Result<ResultBranch, CoseError> {
    match response.outcome.as_mut() {
        Some(Outcome::Result(result)) => result
            .result
            .take()
            .ok_or_else(|| Reason::BackendInternal.into()),
        Some(Outcome::Error(error)) => {
            let reason = match error.error.as_ref() {
                Some(Error::Primitive(value)) => value.reason.as_known(),
                Some(Error::Provider(value)) => value.reason.as_known(),
                Some(Error::Backend(value)) => value.reason.as_known(),
                None => None,
            };
            Err(reason.unwrap_or(Reason::BackendInternal).into())
        }
        None => Err(Reason::BackendInternal.into()),
    }
}

fn capability() -> contract::CoseProviderCapability {
    contract::CoseProviderCapability {
        handle: SIGNER_HANDLE,
        kind: contract::CoseProviderKind::Signer.into(),
    }
}

struct Signer<'a, F> {
    registry: contract::CoseProviderRegistry,
    suite: Suite,
    public_key: &'a [u8],
    // A single operation may ask for a description and exactly one signature.
    // Taking the callback before calling it also avoids borrowing across platform code.
    signer: std::cell::Cell<Option<F>>,
}

impl<F> ProviderTransport for Signer<'_, F>
where
    F: FnOnce(&[u8]) -> Result<Zeroizing<Vec<u8>>, CoseError>,
{
    fn registry(&self) -> &contract::CoseProviderRegistry {
        &self.registry
    }

    fn call(
        &self,
        mut request: contract::CoseProviderCallRequest,
    ) -> contract::CoseProviderCallResponse {
        let result = match request.call.as_mut() {
            Some(Call::Describe(_)) => Ok(ProviderResult::Describe(Box::new(
                contract::CoseProviderDescription {
                    description: Some(Description::Signer(Box::new(
                        contract::CoseProviderSignerDescription {
                            key: MessageField::some(contract::CoseWorkingKey {
                                suite: MessageField::some(contract::CoseSignatureSuite {
                                    registration: self.suite.registration().into(),
                                    curve: self.suite.curve().into(),
                                }),
                                public_key: self.public_key.to_vec().into(),
                                // This capability is scoped to one call and supplies no independent verifier.
                                context_id: vec![0; 32].into(),
                            }),
                            signing_mode: contract::CoseSigningMode::Message.into(),
                            signature_encoding: self.suite.encoding().into(),
                            prehash: Default::default(),
                            verifier: Default::default(),
                        },
                    ))),
                },
            ))),
            Some(Call::Sign(input)) => match input.input.as_ref() {
                Some(Input::Message(message)) => self.sign(&message.encoded),
                _ => Err(CoseError::ProviderUnavailable),
            },
            _ => Err(CoseError::ProviderUnavailable),
        };
        let outcome = match result {
            Ok(result) => ProviderOutcome::Result(Box::new(contract::CoseProviderCallResult {
                result: Some(result),
            })),
            Err(error) => {
                let branch = match error.reason() {
                    Reason::ProviderUnavailable => {
                        Error::Provider(Box::new(contract::CoseProviderError {
                            reason: Reason::ProviderUnavailable.into(),
                        }))
                    }
                    Reason::Sign1InvalidSignatureEncoding => {
                        Error::Primitive(Box::new(contract::CosePrimitiveError {
                            reason: Reason::Sign1InvalidSignatureEncoding.into(),
                        }))
                    }
                    Reason::Sign1InvalidSignature => {
                        Error::Primitive(Box::new(contract::CosePrimitiveError {
                            reason: Reason::Sign1InvalidSignature.into(),
                        }))
                    }
                    _ => Error::Backend(Box::new(contract::CoseBackendError {
                        reason: Reason::BackendInternal.into(),
                    })),
                };
                ProviderOutcome::Error(Box::new(contract::CoseError {
                    error: Some(branch),
                }))
            }
        };
        contract::CoseProviderCallResponse {
            outcome: Some(outcome),
        }
    }
}

impl<F> Signer<'_, F>
where
    F: FnOnce(&[u8]) -> Result<Zeroizing<Vec<u8>>, CoseError>,
{
    fn sign(&self, message: &[u8]) -> Result<ProviderResult, CoseError> {
        let signer = self.signer.take().ok_or(CoseError::ProviderUnavailable)?;
        let signature = signer(message)?;
        self.suite.check_signature(&signature)?;
        let mut signature = if self.suite.is_es256() {
            normalize_der(&signature)?
        } else {
            signature
        };
        // ModernSigner::sign in reallyme-cose verifies the returned signature
        // against the enrolled public key before releasing it.
        Ok(ProviderResult::Sign(Box::new(contract::CoseOpaqueBytes {
            encoded: core::mem::take(&mut *signature).into(),
        })))
    }
}
