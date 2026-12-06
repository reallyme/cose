// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::super::input::{
    encode_options_from_proto, policy_from_parts, signature_algorithm_from_proto,
};
use super::super::map_failure::boundary_error_from_failure;
use super::super::profile_result::operation;
use crate::api::contract::{CoseSign1FinishExternalRequest, CoseSign1PrepareExternalRequest};
use crate::sign1::{
    sign,
    types::CoseSign1KeyResolution,
    verify::{verify_external, VerifiedExternalSign1},
};
use crate::wire::{
    cose_operation_result::Result as Branch, CoseContentMode, CoseErrorReason, CoseOperationResult,
    CoseSign1CreateResult, CoseSign1SignatureStructureResult, CoseSign1VerifyProfileRequest,
    CoseSign1X5ChainResult, CoseWireError, CoseWireResult, CoseX5Chain, CoseX5ChainHeaderPlacement,
};
use buffa::MessageField;

fn invalid() -> CoseWireError {
    CoseWireError::from_reason(CoseErrorReason::CommonInvalidParameter)
}

fn detached(prepared: &CoseSign1PrepareExternalRequest) -> CoseWireResult<bool> {
    match prepared.mode.as_known() {
        Some(CoseContentMode::Attached) => Ok(false),
        Some(CoseContentMode::Detached) => Ok(true),
        _ => Err(invalid()),
    }
}

pub(crate) fn prepare(
    mut input: CoseSign1PrepareExternalRequest,
) -> CoseWireResult<CoseOperationResult> {
    detached(&input)?;
    let algorithm = signature_algorithm_from_proto(input.algorithm)?;
    let options = encode_options_from_proto(input.options.as_option_mut())?;
    let (_, mut message) = sign::prepare(
        algorithm,
        &input.payload,
        Some(&input.kid),
        &input.external_aad,
        &options,
    )
    .map_err(|error| boundary_error_from_failure(error.into()))?;
    Ok(operation(Branch::Sign1PrepareExternal(Box::new(
        CoseSign1SignatureStructureResult {
            signature_structure: core::mem::take(&mut *message).into(),
        },
    ))))
}

pub(crate) fn finish(
    mut input: CoseSign1FinishExternalRequest,
) -> CoseWireResult<CoseOperationResult> {
    let prepared = input.prepared.as_option_mut().ok_or_else(invalid)?;
    let attached = (!detached(prepared)?).then_some(prepared.payload.as_ref());
    let algorithm = signature_algorithm_from_proto(prepared.algorithm)?;
    let options = encode_options_from_proto(prepared.options.as_option_mut())?;
    let (cose, message) = sign::prepare(
        algorithm,
        &prepared.payload,
        Some(&prepared.kid),
        &prepared.external_aad,
        &options,
    )
    .map_err(|error| boundary_error_from_failure(error.into()))?;
    let mut encoded = sign::finish_external(
        cose,
        algorithm,
        attached,
        &message,
        &input.public_key,
        &input.signature,
        options,
    )
    .map_err(|error| boundary_error_from_failure(error.into()))?;
    Ok(operation(Branch::Sign1FinishExternal(Box::new(
        CoseSign1CreateResult {
            cose_sign1: core::mem::take(&mut *encoded).into(),
        },
    ))))
}

pub(crate) fn verify(
    mut request: CoseSign1VerifyProfileRequest,
) -> CoseWireResult<CoseOperationResult> {
    if request.capability.as_option().is_some()
        || request.policy.as_option().is_some()
        || (!request.detached && !request.detached_payload.is_empty())
    {
        return Err(invalid());
    }
    let input = request.request.as_option_mut().ok_or_else(invalid)?;
    let algorithm = signature_algorithm_from_proto(input.public_key_algorithm)?;
    let policy = policy_from_parts(
        input.max_cose_sign1_bytes,
        input.max_detached_payload_bytes,
        input.require_kid,
        &input.allowed_algorithms,
        input.require_tagged_sign1,
        input.expected_type.as_option(),
    )?
    .with_allow_unprotected_x5chain(request.allow_unprotected_x5chain);
    let public_key = core::mem::take(&mut input.public_key).into_zeroizing();
    let VerifiedExternalSign1 {
        verified,
        mut certificates,
        placement,
    } = verify_external(
        &input.cose_sign1,
        request
            .detached
            .then_some(request.detached_payload.as_ref()),
        &input.external_aad,
        &policy,
        |actual, kid| {
            if actual != algorithm {
                return CoseSign1KeyResolution::AlgorithmMismatch;
            }
            if !input.expected_kid.is_empty()
                && !reallyme_crypto::operations::constant_time::equal(kid, &input.expected_kid)
            {
                return CoseSign1KeyResolution::KidMismatch;
            }
            CoseSign1KeyResolution::Resolved(public_key)
        },
    )
    .map_err(boundary_error_from_failure)?;
    let verified = super::result::verify_message(
        verified.payload,
        verified.cose_algorithm,
        verified.kid,
        verified.cose_type,
    )?;
    Ok(operation(Branch::Sign1VerifyExternal(Box::new(
        CoseSign1X5ChainResult {
            verified: MessageField::some(verified),
            placement: placement
                .map(CoseX5ChainHeaderPlacement::from)
                .unwrap_or_default()
                .into(),
            x5chain: if placement.is_some() {
                MessageField::some(CoseX5Chain {
                    certificates_der: certificates
                        .iter_mut()
                        .map(|certificate| core::mem::take(certificate).into())
                        .collect(),
                })
            } else {
                MessageField::default()
            },
        },
    ))))
}
