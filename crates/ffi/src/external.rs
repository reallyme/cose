// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::sign1::{self, Bytes, VerifyPolicy, MAX_AAD, MAX_ENVELOPE, MAX_KID};
use crate::suite::Suite;
use buffa::{Inline, MessageField};
use reallyme_cose::api::contract::{
    cose_operation_request::Operation, cose_operation_result::Result as Branch, cose_type,
    CoseContentMode, CoseErrorReason as Reason, CoseOperationRequest,
    CoseSign1FinishExternalRequest, CoseSign1Options, CoseSign1PrepareExternalRequest,
    CoseSign1VerifyProfileRequest, CoseSign1VerifyRequest, CoseType, CoseX5Chain,
    CoseX5ChainHeaderPlacement,
};
use reallyme_cose::{
    api::execute,
    limits::{MAX_COSE_X5CHAIN_CERTIFICATES, MAX_COSE_X5CHAIN_CERTIFICATE_BYTES},
    CoseError, MAX_COSE_TYPE_TEXT_BYTES,
};
use zeroize::Zeroizing;

// Private FFI framing, independent of COSE: each field has a big-endian u32
// length. Limits apply before copying a field into a generated wipe owner.
pub(crate) const PACKET_LIMIT: usize = 3 * MAX_ENVELOPE + 8192;
const TAGGED: u32 = 1;
const DETACHED: u32 = 2;
const UNTAGGED: u32 = 4;
const LOW_S: u32 = 8;
const UNPROTECTED: u32 = 16;
const NUMERIC_TYPE: u32 = 32;
const HAS_TYPE: u32 = 64;

pub(crate) fn run(
    phase: i32,
    suite: Suite,
    flags: u32,
    mut packet: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    let content = take(&mut packet, MAX_ENVELOPE)?;
    let aad = take(&mut packet, MAX_AAD)?;
    let public_key = take(&mut packet, suite.public_bytes)?;
    let kid = take(&mut packet, MAX_KID)?;
    let typ = take(&mut packet, MAX_COSE_TYPE_TEXT_BYTES)?;
    let chain = take(&mut packet, MAX_ENVELOPE)?;
    let extra = take(&mut packet, MAX_ENVELOPE)?;
    if !packet.is_empty()
        || flags & !(TAGGED | DETACHED | UNTAGGED | LOW_S | UNPROTECTED | NUMERIC_TYPE | HAS_TYPE)
            != 0
    {
        return Err(Reason::CommonInvalidParameter.into());
    }
    let bytes = Bytes {
        content,
        aad,
        public_key,
        kid,
    };
    bytes.validate(
        suite,
        if phase == 2 || flags & DETACHED != 0 {
            MAX_ENVELOPE
        } else {
            sign1::max_payload(suite)?
        },
    )?;
    let typ = decode_typ(typ, flags)?;
    let detached = flags & DETACHED != 0;
    let operation = match phase {
        0 | 1 => {
            // Reserve the option bytes and their framing before releasing bytes to a signer.
            let envelope_payload = if detached { 0 } else { content.len() };
            let required = sign1::sign_capacity(suite, envelope_payload)?
                .checked_add(typ.as_option().map_or(0, |value| match &value.value {
                    Some(cose_type::Value::MediaType(text)) => text.len(),
                    Some(cose_type::Value::ContentFormat(_)) => 8,
                    None => 0,
                }))
                .and_then(|length| length.checked_add(chain.len()))
                .ok_or(CoseError::ResourceLimitExceeded)?;
            if required > MAX_ENVELOPE {
                return Err(CoseError::ResourceLimitExceeded);
            }
            let prepared = CoseSign1PrepareExternalRequest {
                algorithm: suite.registration().into(),
                mode: if detached {
                    CoseContentMode::Detached
                } else {
                    CoseContentMode::Attached
                }
                .into(),
                payload: content.to_vec().into(),
                kid: kid.to_vec().into(),
                external_aad: aad.to_vec().into(),
                options: MessageField::some(CoseSign1Options {
                    tag: flags & TAGGED != 0,
                    x5chain: decode_chain(chain)?,
                    x5chain_header_placement: if flags & UNPROTECTED != 0 {
                        CoseX5ChainHeaderPlacement::Unprotected
                    } else {
                        CoseX5ChainHeaderPlacement::Protected
                    }
                    .into(),
                    protected_type: typ,
                    max_cose_sign1_bytes: 0,
                    limits: MessageField::default(),
                }),
            };
            if phase == 0 {
                if !extra.is_empty() {
                    return Err(Reason::CommonInvalidParameter.into());
                }
                Operation::Sign1PrepareExternal(Box::new(prepared))
            } else {
                suite.check_signature(extra)?;
                let mut signature = if suite.is_es256() {
                    sign1::normalize_der(extra)?
                } else {
                    Zeroizing::new(extra.to_vec())
                };
                Operation::Sign1FinishExternal(Box::new(CoseSign1FinishExternalRequest {
                    prepared: MessageField::some(prepared),
                    public_key: public_key.to_vec().into(),
                    signature: core::mem::take(&mut *signature).into(),
                }))
            }
        }
        2 => {
            if !chain.is_empty() || (!detached && !extra.is_empty()) {
                return Err(Reason::CommonInvalidParameter.into());
            }
            sign1::check_received_profile(
                content,
                VerifyPolicy {
                    require_untagged: flags & UNTAGGED != 0,
                    require_low_s: flags & LOW_S != 0 && suite.is_es256(),
                },
            )?;
            Operation::Sign1VerifyExternal(Box::new(CoseSign1VerifyProfileRequest {
                request: MessageField::some(CoseSign1VerifyRequest {
                    cose_sign1: content.to_vec().into(),
                    public_key: public_key.to_vec().into(),
                    expected_kid: kid.to_vec().into(),
                    public_key_algorithm: suite.registration().into(),
                    require_kid: true,
                    allowed_algorithms: vec![suite.registration().into()].into(),
                    external_aad: aad.to_vec().into(),
                    expected_type: typ,
                    ..Default::default()
                }),
                detached_payload: extra.to_vec().into(),
                detached,
                allow_unprotected_x5chain: flags & UNPROTECTED != 0,
                capability: MessageField::default(),
                policy: MessageField::default(),
            }))
        }
        _ => return Err(Reason::CommonInvalidParameter.into()),
    };
    match &mut sign1::result_branch(execute(CoseOperationRequest {
        operation: Some(operation),
    }))? {
        Branch::Sign1PrepareExternal(value) => {
            Ok(core::mem::take(&mut value.signature_structure).into_zeroizing())
        }
        Branch::Sign1FinishExternal(value) => {
            Ok(core::mem::take(&mut value.cose_sign1).into_zeroizing())
        }
        Branch::Sign1VerifyExternal(value) => {
            let verified = value.verified.as_option().ok_or(Reason::BackendInternal)?;
            let mut output = Zeroizing::new(Vec::new());
            let placement =
                u8::try_from(value.placement.to_i32()).map_err(|_| Reason::BackendInternal)?;
            output.push(placement);
            append(&mut output, &verified.payload)?;
            match verified
                .protected_type
                .as_option()
                .and_then(|typ| typ.value.as_ref())
            {
                Some(cose_type::Value::MediaType(text)) => {
                    output.push(1);
                    append(&mut output, text.as_bytes())?;
                }
                Some(cose_type::Value::ContentFormat(value)) => {
                    output.push(2);
                    append(&mut output, &value.to_be_bytes())?;
                }
                None => output.push(0),
            }
            if let Some(chain) = value.x5chain.as_option() {
                for certificate in &chain.certificates_der {
                    append(&mut output, certificate)?;
                }
            }
            Ok(output)
        }
        _ => Err(Reason::BackendInternal.into()),
    }
}

fn take<'a>(packet: &mut &'a [u8], max: usize) -> Result<&'a [u8], CoseError> {
    let (prefix, rest) = packet
        .split_first_chunk::<4>()
        .ok_or(Reason::CommonInvalidLength)?;
    let count =
        usize::try_from(u32::from_be_bytes(*prefix)).map_err(|_| Reason::CommonInvalidLength)?;
    if count > max {
        return Err(CoseError::ResourceLimitExceeded);
    }
    let (field, suffix) = rest
        .split_at_checked(count)
        .ok_or(Reason::CommonInvalidLength)?;
    *packet = suffix;
    Ok(field)
}

fn append(output: &mut Vec<u8>, field: &[u8]) -> Result<(), CoseError> {
    let count = u32::try_from(field.len()).map_err(|_| Reason::CommonInvalidLength)?;
    output.extend(count.to_be_bytes());
    output.extend_from_slice(field);
    Ok(())
}

fn decode_typ(
    typ: &[u8],
    flags: u32,
) -> Result<MessageField<CoseType, Inline<CoseType>>, CoseError> {
    if flags & HAS_TYPE == 0 {
        if !typ.is_empty() || flags & NUMERIC_TYPE != 0 {
            return Err(Reason::CommonInvalidParameter.into());
        }
        return Ok(MessageField::default());
    }
    let value = if flags & NUMERIC_TYPE != 0 {
        cose_type::Value::ContentFormat(u64::from_be_bytes(
            typ.try_into().map_err(|_| Reason::CommonInvalidLength)?,
        ))
    } else {
        cose_type::Value::MediaType(
            core::str::from_utf8(typ)
                .map_err(|_| Reason::CommonInvalidEncoding)?
                .to_owned()
                .into(),
        )
    };
    Ok(MessageField::some(CoseType { value: Some(value) }))
}

fn decode_chain(
    mut field: &[u8],
) -> Result<MessageField<CoseX5Chain, Inline<CoseX5Chain>>, CoseError> {
    if field.is_empty() {
        return Ok(MessageField::default());
    }
    let mut chain = CoseX5Chain::default();
    while !field.is_empty() {
        if chain.certificates_der.len() >= MAX_COSE_X5CHAIN_CERTIFICATES {
            return Err(CoseError::ResourceLimitExceeded);
        }
        chain.certificates_der.push(
            take(&mut field, MAX_COSE_X5CHAIN_CERTIFICATE_BYTES)?
                .to_vec()
                .into(),
        );
    }
    Ok(MessageField::some(chain))
}
