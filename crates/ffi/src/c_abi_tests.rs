// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    rm_cose_es256_normalize_der, rm_cose_sign1_create, rm_cose_sign1_verify, Input, Output, Receipt,
};
use buffa::Enumeration;
use core::ffi::c_void;
use reallyme_cose::api::contract::{CoseErrorReason as Reason, CoseSignatureAlgorithm};

const EMPTY: Input = Input {
    data: core::ptr::null(),
    len: 0,
};

unsafe extern "C" fn should_not_sign(
    _context: *mut c_void,
    _input: Input,
    _output: Output,
) -> Receipt {
    Receipt {
        status: Reason::BackendInternal.to_i32(),
        written: 0,
    }
}

#[test]
fn rejected_call_cannot_write_output_or_invoke_signer() {
    let mut output = [0xcc; 256];
    let alias = Input {
        data: output.as_ptr(),
        len: 1,
    };
    // SAFETY: All pointers address the live stack arrays. The test supplies an
    // overlapping descriptor to exercise validation before any slice is borrowed.
    let result = unsafe {
        rm_cose_sign1_create(
            CoseSignatureAlgorithm::Es256.to_i32(),
            alias,
            EMPTY,
            EMPTY,
            EMPTY,
            false,
            Some(should_not_sign),
            core::ptr::null_mut(),
            Output {
                data: output.as_mut_ptr(),
                capacity: output.len(),
            },
        )
    };
    assert_eq!(result.status, Reason::CommonInvalidParameter.to_i32());
    assert_eq!(result.written, 0);
    assert_eq!(output, [0xcc; 256]);

    // SAFETY: The empty inputs require no allocation and the output is writable.
    let result = unsafe {
        rm_cose_sign1_create(
            CoseSignatureAlgorithm::Es256.to_i32(),
            EMPTY,
            EMPTY,
            EMPTY,
            EMPTY,
            false,
            Some(should_not_sign),
            core::ptr::null_mut(),
            Output {
                data: output.as_mut_ptr(),
                capacity: 1,
            },
        )
    };
    assert_eq!(result.status, Reason::CommonInvalidLength.to_i32());
    assert_eq!(result.written, 0);
    assert_eq!(output, [0xcc; 256]);
}

#[test]
fn rejects_null_and_overflowing_descriptors_before_reading() {
    for (content, reason) in [
        (
            Input {
                data: core::ptr::null(),
                len: 1,
            },
            Reason::CommonInvalidParameter,
        ),
        (
            Input {
                data: core::ptr::without_provenance(usize::MAX),
                len: 1,
            },
            Reason::CommonResourceLimitExceeded,
        ),
    ] {
        // SAFETY: These malformed descriptors cannot pass the boundary's metadata
        // checks, which reject them before dereferencing the invalid pointers.
        let result = unsafe {
            rm_cose_sign1_verify(
                CoseSignatureAlgorithm::Es256.to_i32(),
                content,
                EMPTY,
                EMPTY,
                EMPTY,
                true,
                true,
                Output {
                    data: core::ptr::null_mut(),
                    capacity: 0,
                },
            )
        };
        assert_eq!(result.status, reason.to_i32());
        assert_eq!(result.written, 0);
    }
}

#[test]
fn normalize_der_rejects_oversized_input_with_invalid_signature_encoding() {
    let oversized = [0x30u8; 73];
    let mut output = [0u8; 72];
    // SAFETY: Both stack buffers are valid, live, and disjoint for this call.
    let result = unsafe {
        rm_cose_es256_normalize_der(
            Input {
                data: oversized.as_ptr(),
                len: oversized.len(),
            },
            Output {
                data: output.as_mut_ptr(),
                capacity: output.len(),
            },
        )
    };
    assert_eq!(
        result.status,
        Reason::Sign1InvalidSignatureEncoding.to_i32()
    );
    assert_eq!(result.written, 0);
}
