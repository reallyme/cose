// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded mobile adapters for the generated external Sign1 operations.

use crate::sign1::{self, Bytes, VerificationChecks, MAX_AAD, MAX_ENVELOPE, MAX_KID};
use crate::suite::Suite;
use buffa::{DecodeOptions, Message};
use reallyme_cose::api::contract::{
    cose_operation_request::Operation, cose_type, CoseContentMode, CoseErrorReason as Reason,
    CoseOperationRequest, CoseOperationResult, CoseSign1PrepareExternalRequest,
    CoseX5ChainHeaderPlacement,
};
use reallyme_cose::{api::execute, CoseError};
use zeroize::Zeroizing;

// Envelope, detached payload and AAD, plus the public key and protobuf framing.
pub(crate) const MESSAGE_LIMIT: usize = 204_800;
const MAX_DEPTH: u32 = 16;
const CONTENT_FORMAT_BYTES: usize = 8;
const CERTIFICATE_FRAMING_BYTES: usize = 4;

pub(crate) fn run(
    encoded: &[u8],
    policy: VerificationChecks,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    if encoded.len() > MESSAGE_LIMIT {
        return Err(CoseError::ResourceLimitExceeded);
    }
    let mut request: CoseOperationRequest = DecodeOptions::new()
        .with_recursion_limit(MAX_DEPTH)
        .with_max_message_size(MESSAGE_LIMIT)
        .with_unknown_field_limit(0)
        .decode_from_slice(encoded)
        .map_err(|_| Reason::CommonMalformedProtobuf)?;
    // SDKs emit a single generated branch. Reject duplicate fields or merged
    // oneofs before interpreting any of the caller's verification policy.
    let canonical = Zeroizing::new(request.encode_to_vec());
    if !reallyme_crypto::operations::constant_time::equal(encoded, &canonical) {
        return Err(Reason::CommonMalformedProtobuf.into());
    }
    drop(canonical);
    let mut verify_check: Option<(Suite, Zeroizing<Vec<u8>>)> = None;
    match request.operation.as_mut() {
        Some(Operation::Sign1PrepareExternal(input)) => {
            validate_prepared(input)?;
        }
        Some(Operation::Sign1FinishExternal(input)) => {
            let prepared = input
                .prepared
                .as_option()
                .ok_or(Reason::CommonInvalidParameter)?;
            let suite = validate_prepared(prepared)?;
            suite.validate_public_key(&input.public_key)?;
            suite.check_signature(&input.signature)?;
        }
        Some(Operation::Sign1VerifyExternal(profile)) => {
            let input = profile
                .request
                .as_option()
                .ok_or(Reason::CommonInvalidParameter)?;
            let suite = Suite::from_wire(input.public_key_algorithm.to_i32())?;
            if profile.detached_payload.len() > MAX_ENVELOPE {
                return Err(CoseError::ResourceLimitExceeded);
            }
            if profile.allow_unprotected_x5chain
                || !input.require_kid
                || *input.allowed_algorithms != [input.public_key_algorithm]
            {
                return Err(Reason::CommonInvalidParameter.into());
            }
            Bytes {
                content: &input.cose_sign1,
                aad: &input.external_aad,
                public_key: &input.public_key,
                kid: &input.expected_kid,
            }
            .validate(suite, MAX_ENVELOPE)?;
            // Defer tag/low-S policy checks until after authoritative COSE verification
            // so malformed or unauthenticated envelopes surface COSE error reasons.
            verify_check = Some((suite, Zeroizing::new(input.cose_sign1.as_slice().to_vec())));
        }
        _ => return Err(Reason::CommonInvalidParameter.into()),
    }
    let result = CoseOperationResult {
        result: Some(sign1::result_branch(execute(request))?),
    };
    if let Some((suite, envelope)) = verify_check {
        policy.check_received(suite, &envelope)?;
    }
    if usize::try_from(
        result
            .try_encoded_len()
            .map_err(|_| Reason::BackendInternal)?,
    )
    .map_err(|_| Reason::BackendInternal)?
        > MESSAGE_LIMIT
    {
        return Err(CoseError::ResourceLimitExceeded);
    }
    Ok(Zeroizing::new(result.encode_to_vec()))
}

fn validate_prepared(input: &CoseSign1PrepareExternalRequest) -> Result<Suite, CoseError> {
    let suite = Suite::from_wire(input.algorithm.to_i32())?;
    if input.kid.is_empty() {
        return Err(Reason::CommonInvalidParameter.into());
    }
    if input.kid.len() > MAX_KID
        || input.external_aad.len() > MAX_AAD
        || input.payload.len() > MAX_ENVELOPE
    {
        return Err(CoseError::ResourceLimitExceeded);
    }
    let options = input
        .options
        .as_option()
        .ok_or(Reason::CommonInvalidParameter)?;
    if options.x5chain_header_placement.as_known() != Some(CoseX5ChainHeaderPlacement::Protected) {
        return Err(Reason::CommonInvalidParameter.into());
    }
    // Preserve the mobile envelope budget before an external signer sees
    // the message. The operation itself validates the actual COSE headers.
    let attached = match input.mode.as_known() {
        Some(CoseContentMode::Attached) => input.payload.len(),
        Some(CoseContentMode::Detached) => 0,
        _ => return Err(Reason::CommonInvalidParameter.into()),
    };
    let typ = match options
        .protected_type
        .as_option()
        .and_then(|t| t.value.as_ref())
    {
        Some(cose_type::Value::MediaType(text)) => text.len(),
        Some(cose_type::Value::ContentFormat(_)) => CONTENT_FORMAT_BYTES,
        None => 0,
    };
    let mut required = sign1::sign_capacity(suite, attached)?
        .checked_add(typ)
        .ok_or(CoseError::ResourceLimitExceeded)?;
    if let Some(chain) = options.x5chain.as_option() {
        for certificate in &chain.certificates_der {
            required = required
                .checked_add(CERTIFICATE_FRAMING_BYTES)
                .and_then(|size| size.checked_add(certificate.len()))
                .ok_or(CoseError::ResourceLimitExceeded)?;
        }
    }
    if required > MAX_ENVELOPE {
        return Err(CoseError::ResourceLimitExceeded);
    }
    Ok(suite)
}
