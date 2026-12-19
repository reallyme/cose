// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

use crate::c_abi::{Callback, Input, Output, Receipt};
use core::ffi::c_void;
#[cfg(feature = "jvm-jni")]
use jni::{
    objects::{JByteArray, JObject},
    sys::{jboolean, jint},
    EnvUnowned,
};
pub(crate) const ABI_VERSION: i32 = 6;
const _: extern "C" fn() -> i32 = crate::c_abi::rm_cose_abi_version;
const _: unsafe extern "C" fn(
    require_untagged: bool,
    require_low_s: bool,
    request: Input,
    output: Output,
) -> Receipt = crate::c_abi::rm_cose_sign1_protobuf;
const _: extern "C" fn(algorithm: i32) -> usize = crate::c_abi::rm_cose_sign1_max_payload;
const _: extern "C" fn() -> usize = crate::c_abi::rm_cose_sign1_max_aad;
const _: extern "C" fn() -> usize = crate::c_abi::rm_cose_sign1_max_envelope;
const _: extern "C" fn(algorithm: i32, payload_len: usize) -> usize =
    crate::c_abi::rm_cose_sign1_capacity;
const _: unsafe extern "C" fn(
    algorithm: i32,
    content: Input,
    aad: Input,
    public_key: Input,
    kid: Input,
    tagged: bool,
    callback: Option<Callback>,
    context: *mut c_void,
    output: Output,
) -> Receipt = crate::c_abi::rm_cose_sign1_create;
const _: unsafe extern "C" fn(
    algorithm: i32,
    content: Input,
    aad: Input,
    public_key: Input,
    kid: Input,
    require_untagged: bool,
    require_low_s: bool,
    output: Output,
) -> Receipt = crate::c_abi::rm_cose_sign1_verify;
const _: unsafe extern "C" fn(input: Input, output: Output) -> Receipt =
    crate::c_abi::rm_cose_es256_normalize_der;
const _: unsafe extern "C" fn(algorithm: i32, input: Input, output: Output) -> Receipt =
    crate::c_abi::rm_cose_derive_kid;
const _: unsafe extern "C" fn(input: Input) -> i32 = crate::c_abi::rm_cose_public_key_registration;
#[cfg(feature = "jvm-jni")]
const _: extern "system" fn(_env: EnvUnowned<'_>, _receiver: JObject<'_>) -> jint =
    crate::jni::Java_me_really_cose_NativeBridge_abiVersionNative;
#[cfg(feature = "jvm-jni")]
const _: for<'local> extern "system" fn(
    env: EnvUnowned<'local>,
    _receiver: JObject<'local>,
    require_untagged: jboolean,
    require_low_s: jboolean,
    request: JByteArray<'local>,
    output: JByteArray<'local>,
) -> jint = crate::jni::Java_me_really_cose_NativeBridge_sign1ProtobufNative;
#[cfg(feature = "jvm-jni")]
const _: extern "system" fn(
    _env: EnvUnowned<'_>,
    _receiver: JObject<'_>,
    algorithm: jint,
    payload_len: jint,
) -> jint = crate::jni::Java_me_really_cose_NativeBridge_signCapacityNative;
#[cfg(feature = "jvm-jni")]
const _: for<'local> extern "system" fn(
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
) -> jint = crate::jni::Java_me_really_cose_NativeBridge_createNative;
#[cfg(feature = "jvm-jni")]
const _: for<'local> extern "system" fn(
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
) -> jint = crate::jni::Java_me_really_cose_NativeBridge_verifyNative;
#[cfg(feature = "jvm-jni")]
const _: for<'local> extern "system" fn(
    env: EnvUnowned<'local>,
    _receiver: JObject<'local>,
    input: JByteArray<'local>,
    output: JByteArray<'local>,
) -> jint = crate::jni::Java_me_really_cose_NativeBridge_normalizeDerNative;
#[cfg(feature = "jvm-jni")]
const _: for<'local> extern "system" fn(
    env: EnvUnowned<'local>,
    _receiver: JObject<'local>,
    algorithm: jint,
    input: JByteArray<'local>,
    output: JByteArray<'local>,
) -> jint = crate::jni::Java_me_really_cose_NativeBridge_deriveKidNative;
#[cfg(feature = "jvm-jni")]
const _: for<'local> extern "system" fn(
    env: EnvUnowned<'local>,
    _class: JObject<'local>,
    input: JByteArray<'local>,
) -> jint = crate::jni::Java_me_really_cose_NativeBridge_publicKeyRegistrationNative;
