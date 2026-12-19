// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native transport for the Swift and Kotlin COSE Sign1 facades.

#[cfg(all(feature = "native", not(target_arch = "wasm32")))]
#[path = "generated_contract/abi.rs"]
mod abi;
#[cfg(all(feature = "native", not(target_arch = "wasm32")))]
mod c_abi;
#[cfg(all(feature = "native", not(target_arch = "wasm32")))]
mod external;
#[cfg(all(feature = "native", not(target_arch = "wasm32")))]
mod inspect_public_key;
#[cfg(all(feature = "jvm-jni", not(target_arch = "wasm32")))]
mod jni;
#[cfg(all(feature = "native", not(target_arch = "wasm32")))]
mod sign1;
#[cfg(all(feature = "native", not(target_arch = "wasm32")))]
mod suite;
#[cfg(test)]
#[cfg(all(feature = "native", not(target_arch = "wasm32")))]
#[path = "tests.rs"]
mod tests;
