// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! WebAssembly transport for the generated ReallyMe COSE operation contract.

#![forbid(unsafe_code)]
#![cfg(target_arch = "wasm32")]

#[path = "generated_contract/abi.rs"]
mod abi;
mod operation;

pub use operation::{execute_operation, execute_operation_json, max_message_bytes};
