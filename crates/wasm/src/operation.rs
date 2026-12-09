// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{EnumValue, Message};
use js_sys::{ArrayBuffer, Uint8Array};
use reallyme_cose::wire::{
    cose_error_proto, cose_operation_response_v2, execute_operation_proto,
    execute_operation_proto_json, CoseErrorProto, CoseErrorReason, CoseOperationResponseV2,
    CosePrimitiveError, MAX_COSE_PROTO_JSON_BYTES, MAX_COSE_PROTO_MESSAGE_BYTES,
};
use wasm_bindgen::{prelude::wasm_bindgen, JsCast};
use zeroize::Zeroizing;

/// Size limit used by the binary request and response contract.
#[wasm_bindgen(js_name = maxMessageBytes)]
#[must_use]
pub fn max_message_bytes() -> usize {
    MAX_COSE_PROTO_MESSAGE_BYTES
}

/// Execute a binary protobuf request and return the binary V2 response.
#[wasm_bindgen(js_name = executeOperation)]
#[must_use]
pub fn execute_operation(input: &Uint8Array) -> Uint8Array {
    let bytes = match copy_bounded(input, MAX_COSE_PROTO_MESSAGE_BYTES) {
        Ok(bytes) => bytes,
        Err(reason) => return primitive_error(reason),
    };
    Uint8Array::from(execute_operation_proto(bytes.as_slice()).as_slice())
}

/// Execute a strict UTF-8 ProtoJSON request and return the binary V2 response.
#[wasm_bindgen(js_name = executeOperationJson)]
#[must_use]
pub fn execute_operation_json(input: &Uint8Array) -> Uint8Array {
    let bytes = match copy_bounded(input, MAX_COSE_PROTO_JSON_BYTES) {
        Ok(bytes) => bytes,
        Err(reason) => return primitive_error(reason),
    };
    let Ok(json) = core::str::from_utf8(bytes.as_slice()) else {
        return primitive_error(CoseErrorReason::CommonMalformedJson);
    };
    Uint8Array::from(execute_operation_proto_json(json).as_slice())
}

fn copy_bounded(input: &Uint8Array, limit: usize) -> Result<Zeroizing<Vec<u8>>, CoseErrorReason> {
    if !ArrayBuffer::is_view(input.as_ref()) || !input.is_instance_of::<Uint8Array>() {
        return Err(CoseErrorReason::CommonInvalidParameter);
    }
    let backing = input.buffer();
    // Shared or resizable backing can change during admission and copying.
    // Keep key material on a fixed, privately owned JavaScript byte view.
    if !backing.is_instance_of::<ArrayBuffer>() || backing.resizable() || backing.detached() {
        return Err(CoseErrorReason::CommonInvalidParameter);
    }
    let length = usize::try_from(input.length())
        .map_err(|_| CoseErrorReason::CommonResourceLimitExceeded)?;
    if length > limit {
        return Err(CoseErrorReason::CommonResourceLimitExceeded);
    }
    // Allocate the exact admitted length before copying caller-controlled bytes
    // into a Rust owner. The same owner wipes both binary and ProtoJSON inputs.
    let mut bytes = Zeroizing::new(vec![0_u8; length]);
    input.copy_to(bytes.as_mut_slice());
    Ok(bytes)
}

fn primitive_error(reason: CoseErrorReason) -> Uint8Array {
    let response = CoseOperationResponseV2 {
        outcome: Some(cose_operation_response_v2::Outcome::Error(Box::new(
            CoseErrorProto {
                error: Some(cose_error_proto::Error::Primitive(Box::new(
                    CosePrimitiveError {
                        reason: EnumValue::from(reason),
                    },
                ))),
            },
        ))),
    };
    Uint8Array::from(response.encode_to_vec().as_slice())
}
