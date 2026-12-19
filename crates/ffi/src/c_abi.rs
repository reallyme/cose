// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(unsafe_code)]

use crate::sign1::{self, Bytes, VerificationChecks, MAX_AAD, MAX_ENVELOPE, MAX_KID};
use crate::suite::{Suite, KEY_ID_BYTES, MAX_ES256_DER_BYTES};
use buffa::Enumeration;
use core::ffi::c_void;
use core::ops::Range;
use reallyme_cose::{api::contract::CoseErrorReason as Reason, CoseError};
use zeroize::Zeroizing;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Input {
    data: *const u8,
    len: usize,
}

#[repr(C)]
pub(crate) struct Output {
    data: *mut u8,
    capacity: usize,
}

#[repr(C)]
pub(crate) struct Receipt {
    status: i32,
    written: usize,
}

pub(crate) type Callback = unsafe extern "C" fn(*mut c_void, Input, Output) -> Receipt;

#[no_mangle]
pub extern "C" fn rm_cose_abi_version() -> i32 {
    crate::abi::ABI_VERSION
}

/// Execute a split-signing or metadata-verification operation.
///
/// # Safety
/// The caller owns the immutable request and exclusive output for the entire
/// call. Both ranges must be valid and disjoint. No pointers are retained.
#[no_mangle]
pub unsafe extern "C" fn rm_cose_sign1_protobuf(
    require_untagged: bool,
    require_low_s: bool,
    request: Input,
    output: Output,
) -> Receipt {
    guard(|| {
        let bound = crate::external::MESSAGE_LIMIT;
        let output_range = checked_range(output.data.addr(), output.capacity, bound)?;
        check_disjoint(request, bound, &output_range)?;
        // SAFETY: The caller keeps the validated request readable and immutable.
        let result = crate::external::run(
            unsafe { read(request) },
            VerificationChecks {
                require_untagged,
                require_low_s,
            },
        )?;
        // SAFETY: The exclusive checked output cannot overlap the owned result.
        unsafe { write_output(output, &result) }
    })
}

#[no_mangle]
pub extern "C" fn rm_cose_sign1_max_payload(algorithm: i32) -> usize {
    std::panic::catch_unwind(|| {
        Suite::from_wire(algorithm)
            .and_then(sign1::max_payload)
            .unwrap_or_default()
    })
    .unwrap_or_default()
}

#[no_mangle]
pub extern "C" fn rm_cose_sign1_max_aad() -> usize {
    MAX_AAD
}

#[no_mangle]
pub extern "C" fn rm_cose_sign1_max_envelope() -> usize {
    MAX_ENVELOPE
}

#[no_mangle]
pub extern "C" fn rm_cose_sign1_capacity(algorithm: i32, payload_len: usize) -> usize {
    std::panic::catch_unwind(|| {
        Suite::from_wire(algorithm)
            .and_then(|suite| sign1::sign_capacity(suite, payload_len))
            .unwrap_or_default()
    })
    .unwrap_or_default()
}

/// Make an attached, optionally tagged Sign1 using the scoped callback.
///
/// # Safety
/// Each nonempty input that passes the range checks must remain readable and
/// immutable for the call. The accepted output range must be writable and exclusive.
/// The callback and its opaque context must remain valid until the call returns.
/// The callback must not unwind, retain borrowed pointers, or access these buffers
/// through any alias. The caller retains all input, output and context storage.
#[no_mangle]
pub unsafe extern "C" fn rm_cose_sign1_create(
    algorithm: i32,
    content: Input,
    aad: Input,
    public_key: Input,
    kid: Input,
    tagged: bool,
    callback: Option<Callback>,
    context: *mut c_void,
    output: Output,
) -> Receipt {
    guard(|| {
        let suite = Suite::from_wire(algorithm)?;
        require_capacity(&output, sign1::sign_capacity(suite, content.len)?)?;
        let callback = callback.ok_or(CoseError::ProviderUnavailable)?;
        // SAFETY: The caller guarantees all input allocations and exclusive output
        // for this synchronous call. This helper checks lengths and disjointness.
        let bytes = unsafe {
            read_inputs(
                content,
                aad,
                public_key,
                kid,
                &output,
                (sign1::max_payload(suite)?, suite.public_bytes),
            )?
        };
        let envelope = sign1::sign(suite, bytes, tagged, |message| {
            call_signer(callback, context, message, suite.callback_signature_bytes())
        })?;
        // SAFETY: Output is caller-owned and disjoint from the Rust-owned result.
        unsafe { write_output(output, &envelope) }
    })
}

/// Verify an attached Sign1 using a trusted public key and expected kid.
///
/// # Safety
/// Each nonempty input that passes the range checks must remain readable and
/// immutable for the call. The accepted output range must be writable and exclusive.
/// No buffer pointer is retained on return.
#[no_mangle]
pub unsafe extern "C" fn rm_cose_sign1_verify(
    algorithm: i32,
    content: Input,
    aad: Input,
    public_key: Input,
    kid: Input,
    require_untagged: bool,
    require_low_s: bool,
    output: Output,
) -> Receipt {
    guard(|| {
        let suite = Suite::from_wire(algorithm)?;
        // SAFETY: The caller guarantees all allocations for this synchronous call.
        // The helper checks lengths and disjointness before creating any slice.
        let bytes = unsafe {
            read_inputs(
                content,
                aad,
                public_key,
                kid,
                &output,
                (MAX_ENVELOPE, suite.public_bytes),
            )?
        };
        let payload = sign1::verify(
            suite,
            bytes,
            VerificationChecks {
                require_untagged,
                require_low_s,
            },
        )?;
        // SAFETY: Output is caller-owned and disjoint from the Rust-owned result.
        unsafe { write_output(output, &payload) }
    })
}

/// Normalize a canonical DER P-256 signature to low-S DER.
///
/// # Safety
/// Nonempty ranges must be valid for this synchronous call. The input is
/// immutable and the output must be exclusively writable. Neither is retained.
#[no_mangle]
pub unsafe extern "C" fn rm_cose_es256_normalize_der(input: Input, output: Output) -> Receipt {
    guard(|| {
        let out_range = checked_range(output.data.addr(), output.capacity, MAX_ES256_DER_BYTES)?;
        check_disjoint(input, MAX_ES256_DER_BYTES, &out_range).map_err(|error| {
            if error == CoseError::ResourceLimitExceeded && input.len > MAX_ES256_DER_BYTES {
                CoseError::InvalidSignatureEncoding
            } else {
                error
            }
        })?;
        // SAFETY: The caller owns both checked ranges, which cannot overlap.
        let signature = sign1::normalize_der(unsafe { read(input) })?;
        // SAFETY: The checked output stays exclusive and the result is Rust-owned.
        unsafe { write_output(output, &signature) }
    })
}

/// Derive the COSE key identifier from a public key for the selected suite.
///
/// # Safety
/// The input is immutable, the output is exclusively writable, and neither
/// range may outlive the allocation or overlap the other during the call.
#[no_mangle]
pub unsafe extern "C" fn rm_cose_derive_kid(
    algorithm: i32,
    input: Input,
    output: Output,
) -> Receipt {
    guard(|| {
        let suite = Suite::from_wire(algorithm)?;
        let out_range = checked_range(output.data.addr(), output.capacity, KEY_ID_BYTES)?;
        check_disjoint(input, suite.public_bytes, &out_range)?;
        require_capacity(&output, KEY_ID_BYTES)?;
        // SAFETY: The caller keeps the checked, disjoint input immutable.
        let kid = suite.derive_kid(unsafe { read(input) })?;
        // SAFETY: The checked output is exclusive and the derived identifier is Rust-owned.
        unsafe { write_output(output, &kid) }
    })
}

fn guard(call: impl FnOnce() -> Result<usize, CoseError>) -> Receipt {
    let (status, written) = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)) {
        Ok(Ok(written)) => (0, written),
        Ok(Err(error)) => (error.reason().to_i32(), 0),
        Err(_) => (Reason::BackendInternal.to_i32(), 0),
    };
    Receipt { status, written }
}

fn call_signer(
    callback: Callback,
    context: *mut c_void,
    message: &[u8],
    max_signature: usize,
) -> Result<Zeroizing<Vec<u8>>, CoseError> {
    let mut signature = Zeroizing::new(vec![0u8; max_signature]);
    // SAFETY: The caller owns the callback/context for this call. The immutable
    // message and exclusively borrowed stack buffer are valid only until it returns.
    let receipt = unsafe {
        callback(
            context,
            Input {
                data: message.as_ptr(),
                len: message.len(),
            },
            Output {
                data: signature.as_mut_ptr(),
                capacity: signature.len(),
            },
        )
    };
    match Reason::from_i32(receipt.status) {
        Some(Reason::Unspecified) => signature
            .get(..receipt.written)
            .map(|bytes| Zeroizing::new(bytes.to_vec()))
            .ok_or(CoseError::InvalidSignatureEncoding),
        Some(Reason::ProviderUnavailable) => Err(CoseError::ProviderUnavailable),
        Some(Reason::Sign1InvalidSignatureEncoding) => Err(CoseError::InvalidSignatureEncoding),
        _ => Err(Reason::BackendInternal.into()),
    }
}

fn checked_range(address: usize, len: usize, max: usize) -> Result<Range<usize>, CoseError> {
    if len > max || len > isize::MAX.unsigned_abs() {
        return Err(CoseError::ResourceLimitExceeded);
    }
    if address == 0 && len != 0 {
        return Err(Reason::CommonInvalidParameter.into());
    }
    let end = address
        .checked_add(len)
        .ok_or(CoseError::ResourceLimitExceeded)?;
    Ok(address..end)
}

fn check_disjoint(input: Input, max: usize, output: &Range<usize>) -> Result<(), CoseError> {
    let input = checked_range(input.data.addr(), input.len, max)?;
    if !input.is_empty()
        && !output.is_empty()
        && input.start < output.end
        && output.start < input.end
    {
        return Err(Reason::CommonInvalidParameter.into());
    }
    Ok(())
}

unsafe fn read_inputs<'a>(
    content: Input,
    aad: Input,
    public_key: Input,
    kid: Input,
    output: &'a Output,
    (max_content, max_public_key): (usize, usize),
) -> Result<Bytes<'a>, CoseError> {
    let output = checked_range(output.data.addr(), output.capacity, MAX_ENVELOPE)?;
    for (input, max) in [
        (content, max_content),
        (aad, MAX_AAD),
        (public_key, max_public_key),
        (kid, MAX_KID),
    ] {
        check_disjoint(input, max, &output)?;
    }
    // SAFETY: The caller guarantees the underlying allocations through the
    // borrow of the output descriptor, and all ranges passed the checks above.
    Ok(unsafe {
        Bytes {
            content: read(content),
            aad: read(aad),
            public_key: read(public_key),
            kid: read(kid),
        }
    })
}

unsafe fn read<'a>(input: Input) -> &'a [u8] {
    if input.len == 0 {
        return &[];
    }
    // SAFETY: The range is nonempty, checked, nonnull, and caller-owned for 'a.
    unsafe { core::slice::from_raw_parts(input.data, input.len) }
}

fn require_capacity(output: &Output, required: usize) -> Result<(), CoseError> {
    if output.capacity < required {
        return Err(Reason::CommonInvalidLength.into());
    }
    Ok(())
}

unsafe fn write_output(output: Output, bytes: &[u8]) -> Result<usize, CoseError> {
    require_capacity(&output, bytes.len())?;
    if !bytes.is_empty() {
        // SAFETY: Ranges were validated before execution. Source is Rust-owned
        // and the caller's output is exclusively writable and non-overlapping.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), output.data, bytes.len()) };
    }
    Ok(bytes.len())
}

#[cfg(test)]
#[path = "c_abi_tests.rs"]
mod tests;

/// Return the positive protobuf signature registration or a negative error reason.
///
/// # Safety
/// The caller owns a readable, immutable range for the duration of this
/// call. No pointer or key material is retained after return.
#[no_mangle]
pub unsafe extern "C" fn rm_cose_public_key_registration(input: Input) -> i32 {
    let receipt = guard(|| {
        checked_range(
            input.data.addr(),
            input.len,
            crate::inspect_public_key::MAX_ENCODED_KEY,
        )?;
        // SAFETY: The caller guarantees immutability and lifetime. The range
        // has been checked for null, address overflow and the key byte limit.
        crate::inspect_public_key::registration(unsafe { read(input) })
    });
    if receipt.status != 0 {
        return receipt
            .status
            .checked_neg()
            .unwrap_or(-Reason::BackendInternal.to_i32());
    }
    i32::try_from(receipt.written).unwrap_or(-Reason::BackendInternal.to_i32())
}
