// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(all(feature = "wire", not(any(feature = "native", feature = "wasm"))))]
compile_error!(
    "reallyme-cose `wire` requires a runtime lane: enable feature `native` for Rust crypto or `wasm` for wasm32-unknown-unknown"
);
#[cfg(all(
    feature = "cose-crypto",
    not(any(feature = "native", feature = "wasm"))
))]
compile_error!("reallyme-cose `cose-crypto` requires the `native` or `wasm` runtime lane");
