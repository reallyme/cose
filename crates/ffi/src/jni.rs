// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(unsafe_code)]

use crate::sign1::{self, Bytes, VerificationChecks, MAX_AAD, MAX_ENVELOPE, MAX_KID};
use crate::suite::{Suite, KEY_ID_BYTES, MAX_ES256_DER_BYTES};
use buffa::Enumeration;
use jni::objects::{JByteArray, JObject, JValue};
use jni::sys::{jboolean, jbyte, jint};
use jni::{Env, EnvUnowned, Outcome};
use reallyme_cose::{api::contract::CoseErrorReason as Reason, CoseError};
use zeroize::Zeroizing;

#[no_mangle]
pub extern "system" fn Java_me_really_cose_NativeBridge_abiVersionNative(
    _env: EnvUnowned<'_>,
    _receiver: JObject<'_>,
) -> jint {
    crate::c_abi::rm_cose_abi_version()
}

#[no_mangle]
pub extern "system" fn Java_me_really_cose_NativeBridge_sign1ProtobufNative<'local>(
    env: EnvUnowned<'local>,
    _receiver: JObject<'local>,
    require_untagged: jboolean,
    require_low_s: jboolean,
    request: JByteArray<'local>,
    output: JByteArray<'local>,
) -> jint {
    boundary(env, |env| {
        let bound = crate::external::MESSAGE_LIMIT;
        let capacity = array_len(env, &output, bound)?;
        reject_alias(env, &request, &output)?;
        let request = read(env, &request, bound)?;
        let result = crate::external::run(
            &request,
            VerificationChecks {
                require_untagged,
                require_low_s,
            },
        )?;
        write(env, &output, capacity, &result)
    })
}

#[no_mangle]
pub extern "system" fn Java_me_really_cose_NativeBridge_signCapacityNative(
    _env: EnvUnowned<'_>,
    _receiver: JObject<'_>,
    algorithm: jint,
    payload_len: jint,
) -> jint {
    let outcome = std::panic::catch_unwind(|| {
        let result = Suite::from_wire(algorithm).and_then(|suite| {
            let len = usize::try_from(payload_len).map_err(|_| Reason::CommonInvalidLength)?;
            sign1::sign_capacity(suite, len)
        });
        count_or_reason(result)
    });
    outcome.unwrap_or(-Reason::BackendInternal.to_i32())
}

#[no_mangle]
pub extern "system" fn Java_me_really_cose_NativeBridge_createNative<'local>(
    env: EnvUnowned<'local>,
    _receiver: JObject<'local>,
    algorithm: jint,
    content: JByteArray<'local>,
    aad: JByteArray<'local>,
    public_key: JByteArray<'local>,
    kid: JByteArray<'local>,
    tagged: jboolean,
    signer: JObject<'local>,
    output: JByteArray<'local>,
) -> jint {
    boundary(env, |env| {
        let suite = Suite::from_wire(algorithm)?;
        let (input, capacity) = read_inputs(
            env,
            &content,
            &aad,
            &public_key,
            &kid,
            &output,
            (sign1::max_payload(suite)?, suite.public_bytes),
        )?;
        if capacity < sign1::sign_capacity(suite, input.content.len())? {
            return Err(Reason::CommonInvalidLength.into());
        }
        if signer.is_null() {
            return Err(CoseError::ProviderUnavailable);
        }
        let sealed = sign1::sign(suite, input.borrow(), tagged, |message| {
            sign(env, &signer, message, suite.callback_signature_bytes())
        })?;
        write(env, &output, capacity, &sealed)
    })
}

#[no_mangle]
pub extern "system" fn Java_me_really_cose_NativeBridge_verifyNative<'local>(
    env: EnvUnowned<'local>,
    _receiver: JObject<'local>,
    algorithm: jint,
    content: JByteArray<'local>,
    aad: JByteArray<'local>,
    public_key: JByteArray<'local>,
    kid: JByteArray<'local>,
    require_untagged: jboolean,
    require_low_s: jboolean,
    output: JByteArray<'local>,
) -> jint {
    boundary(env, |env| {
        let suite = Suite::from_wire(algorithm)?;
        let (input, capacity) = read_inputs(
            env,
            &content,
            &aad,
            &public_key,
            &kid,
            &output,
            (MAX_ENVELOPE, suite.public_bytes),
        )?;
        let verified = sign1::verify(
            suite,
            input.borrow(),
            VerificationChecks {
                require_untagged,
                require_low_s,
            },
        )?;
        write(env, &output, capacity, &verified)
    })
}

#[no_mangle]
pub extern "system" fn Java_me_really_cose_NativeBridge_normalizeDerNative<'local>(
    env: EnvUnowned<'local>,
    _receiver: JObject<'local>,
    input: JByteArray<'local>,
    output: JByteArray<'local>,
) -> jint {
    boundary(env, |env| {
        let capacity = array_len(env, &output, MAX_ES256_DER_BYTES)?;
        reject_alias(env, &input, &output)?;
        let input = read(env, &input, MAX_ES256_DER_BYTES).map_err(|error| {
            if error == CoseError::ResourceLimitExceeded {
                CoseError::InvalidSignatureEncoding
            } else {
                error
            }
        })?;
        let canonical = sign1::normalize_der(&input)?;
        write(env, &output, capacity, &canonical)
    })
}

#[no_mangle]
pub extern "system" fn Java_me_really_cose_NativeBridge_deriveKidNative<'local>(
    env: EnvUnowned<'local>,
    _receiver: JObject<'local>,
    algorithm: jint,
    input: JByteArray<'local>,
    output: JByteArray<'local>,
) -> jint {
    boundary(env, |env| {
        let suite = Suite::from_wire(algorithm)?;
        let capacity = array_len(env, &output, KEY_ID_BYTES)?;
        reject_alias(env, &input, &output)?;
        if capacity < KEY_ID_BYTES {
            return Err(Reason::CommonInvalidLength.into());
        }
        let input = read(env, &input, suite.public_bytes)?;
        let kid = suite.derive_kid(&input)?;
        write(env, &output, capacity, &kid)
    })
}

fn boundary<'local>(
    mut env: EnvUnowned<'local>,
    operation: impl FnOnce(&mut Env<'local>) -> Result<usize, CoseError>,
) -> jint {
    // with_env catches Rust unwind. Clear any managed exception before returning
    // a reason so exception text and pending state stay out of the native contract.
    let outcome = env
        .with_env(|env| -> jni::errors::Result<Result<usize, CoseError>> {
            let result = operation(env);
            if env.exception_check() {
                env.exception_clear();
                return Ok(Err(Reason::BackendInternal.into()));
            }
            Ok(result)
        })
        .into_outcome();
    match outcome {
        Outcome::Ok(result) => count_or_reason(result),
        Outcome::Err(_) | Outcome::Panic(_) => -Reason::BackendInternal.to_i32(),
    }
}

fn count_or_reason(result: Result<usize, CoseError>) -> jint {
    match result {
        Ok(written) => jint::try_from(written).unwrap_or(-Reason::BackendInternal.to_i32()),
        Err(error) => -error.reason().to_i32(),
    }
}

struct OwnedInputs {
    content: Zeroizing<Vec<u8>>,
    aad: Zeroizing<Vec<u8>>,
    public_key: Zeroizing<Vec<u8>>,
    kid: Zeroizing<Vec<u8>>,
}

impl OwnedInputs {
    fn borrow(&self) -> Bytes<'_> {
        Bytes {
            content: &self.content,
            aad: &self.aad,
            public_key: &self.public_key,
            kid: &self.kid,
        }
    }
}

fn read_inputs(
    env: &mut Env<'_>,
    content: &JByteArray<'_>,
    aad: &JByteArray<'_>,
    public_key: &JByteArray<'_>,
    kid: &JByteArray<'_>,
    output: &JByteArray<'_>,
    (max_content, max_public_key): (usize, usize),
) -> Result<(OwnedInputs, usize), CoseError> {
    let capacity = array_len(env, output, MAX_ENVELOPE)?;
    // JNI references can differ even when they name the same Java array. Reject
    // overlap before taking snapshots so writing a result cannot mutate an input.
    for input in [content, aad, public_key, kid] {
        reject_alias(env, input, output)?;
    }
    Ok((
        OwnedInputs {
            content: read(env, content, max_content)?,
            aad: read(env, aad, MAX_AAD)?,
            public_key: read(env, public_key, max_public_key)?,
            kid: read(env, kid, MAX_KID)?,
        },
        capacity,
    ))
}

fn reject_alias(
    env: &Env<'_>,
    input: &JByteArray<'_>,
    output: &JByteArray<'_>,
) -> Result<(), CoseError> {
    if env
        .is_same_object(input, output)
        .map_err(|_| Reason::BackendInternal)?
    {
        return Err(Reason::CommonInvalidParameter.into());
    }
    Ok(())
}

fn array_len(env: &Env<'_>, array: &JByteArray<'_>, max: usize) -> Result<usize, CoseError> {
    if array.is_null() {
        return Err(Reason::CommonInvalidParameter.into());
    }
    let len = array.len(env).map_err(|_| Reason::BackendInternal)?;
    if len > max {
        return Err(CoseError::ResourceLimitExceeded);
    }
    Ok(len)
}

fn read(
    env: &mut Env<'_>,
    array: &JByteArray<'_>,
    max: usize,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    array_len(env, array, max)?;
    env.convert_byte_array(array)
        .map(Zeroizing::new)
        .map_err(|_| Reason::BackendInternal.into())
}

fn write(
    env: &Env<'_>,
    output: &JByteArray<'_>,
    capacity: usize,
    bytes: &[u8],
) -> Result<usize, CoseError> {
    if bytes.len() > capacity {
        return Err(Reason::CommonInvalidLength.into());
    }
    let bytes = Zeroizing::new(
        bytes
            .iter()
            .map(|byte| jbyte::from_ne_bytes([*byte]))
            .collect::<Vec<_>>(),
    );
    output
        .set_region(env, 0, &bytes)
        .map_err(|_| Reason::BackendInternal)?;
    Ok(bytes.len())
}

fn sign(
    env: &mut Env<'_>,
    signer: &JObject<'_>,
    message: &[u8],
    max_signature: usize,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    let output = JByteArray::new(env, max_signature).map_err(|_| Reason::BackendInternal)?;
    let message_len = message.len();
    let message = env
        .byte_array_from_slice(message)
        .map_err(|_| Reason::BackendInternal)?;
    let signed = env
        .call_method(
            signer,
            jni::jni_str!("sign"),
            jni::jni_sig!("([B[B)I"),
            &[
                JValue::Object(message.as_ref()),
                JValue::Object(output.as_ref()),
            ],
        )
        .and_then(|value| value.i());
    if env.exception_check() {
        env.exception_clear();
    }
    let status = signed.map_err(|_| Reason::BackendInternal);
    let signature = status.and_then(|written| {
        if written == -Reason::ProviderUnavailable.to_i32() {
            return Err(Reason::ProviderUnavailable);
        }
        if written == -Reason::Sign1InvalidSignatureEncoding.to_i32() {
            return Err(Reason::Sign1InvalidSignatureEncoding);
        }
        let len = usize::try_from(written).map_err(|_| Reason::BackendInternal)?;
        let mut bytes = Zeroizing::new(vec![0_i8; max_signature]);
        let signature = bytes
            .get_mut(..len)
            .ok_or(Reason::Sign1InvalidSignatureEncoding)?;
        output
            .get_region(env, 0, signature)
            .map_err(|_| Reason::BackendInternal)?;
        Ok(Zeroizing::new(
            signature.iter().map(|byte| byte.to_ne_bytes()[0]).collect(),
        ))
    });
    // The managed trampoline wipes the message on return. Also wipe both arrays
    // here using a fixed stack buffer, clearing any pending JNI exception first.
    let wiped_message = wipe_byte_array(env, &message, message_len);
    let wiped_output = wipe_byte_array(env, &output, max_signature);
    if !wiped_message || !wiped_output {
        return Err(Reason::BackendInternal.into());
    }
    signature.map_err(Into::into)
}

fn wipe_byte_array(env: &Env<'_>, array: &JByteArray<'_>, len: usize) -> bool {
    const ZERO_CHUNK: [jbyte; 4096] = [0; 4096];
    if env.exception_check() {
        env.exception_clear();
    }
    let mut offset = 0usize;
    while offset < len {
        let Some(remaining) = len.checked_sub(offset) else {
            return false;
        };
        let chunk = remaining.min(ZERO_CHUNK.len());
        let Some(zeros) = ZERO_CHUNK.get(..chunk) else {
            return false;
        };
        let Ok(start) = jni::sys::jsize::try_from(offset) else {
            return false;
        };
        if array.set_region(env, start, zeros).is_err() {
            if env.exception_check() {
                env.exception_clear();
            }
            return false;
        }
        let Some(next) = offset.checked_add(chunk) else {
            return false;
        };
        offset = next;
    }
    true
}

#[no_mangle]
pub extern "system" fn Java_me_really_cose_NativeBridge_publicKeyRegistrationNative<'local>(
    env: EnvUnowned<'local>,
    _class: JObject<'local>,
    input: JByteArray<'local>,
) -> jint {
    boundary(env, |env| {
        let key = read(env, &input, crate::inspect_public_key::MAX_ENCODED_KEY)?;
        crate::inspect_public_key::registration(&key)
    })
}
