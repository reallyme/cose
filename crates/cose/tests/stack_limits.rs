// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Release-mode stack budgets for the public COSE signing and key boundaries.

#![cfg(all(feature = "cose-crypto", not(debug_assertions)))]
#![allow(clippy::expect_used)]

#[path = "support/stack_contract.rs"]
mod stack_contract;

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::process::Command;

    use super::stack_contract::{exercise_with_headroom, fixture};

    const CASE_VARIABLE: &str = "REALLYME_COSE_STACK_CASE";
    const P256_STACK_BYTES: usize = 131_072;
    const LARGE_STACK_BYTES: usize = 262_144;
    const WORKER_TEST: &str = "native::stack_worker";

    fn check_in_fresh_process(case: &str) {
        // Each curve starts with cold backend tables. A stack overflow aborts
        // the worker process and must not terminate the remaining test suite.
        let status = Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", WORKER_TEST, "--ignored", "--test-threads=1"])
            .env(CASE_VARIABLE, case)
            .status()
            .expect("stack worker must start");
        assert!(status.success(), "bounded stack worker failed for {case}");
    }

    #[test]
    fn esp256_fits_128_kib_with_live_caller_headroom() {
        check_in_fresh_process("esp256");
    }

    #[test]
    fn es256_fits_128_kib_with_live_caller_headroom() {
        check_in_fresh_process("es256");
    }

    #[test]
    fn esp384_fits_256_kib_with_live_caller_headroom() {
        check_in_fresh_process("esp384");
    }

    #[test]
    fn esp512_fits_256_kib_with_live_caller_headroom() {
        check_in_fresh_process("esp512");
    }

    #[test]
    #[ignore = "run by the fresh-process stack-budget tests"]
    fn stack_worker() {
        let selected = std::env::var(CASE_VARIABLE).expect("fixed worker case");
        let stack_bytes = match selected.as_str() {
            "esp256" | "es256" => Some(P256_STACK_BYTES),
            "esp384" | "esp512" => Some(LARGE_STACK_BYTES),
            _ => None,
        }
        .expect("fixed stack worker case");
        let case = fixture(&selected).expect("committed public test fixture");
        let worker = std::thread::Builder::new()
            .stack_size(stack_bytes)
            .spawn(move || {
                // Cover first-use initialization and subsequent calls on the
                // same stack, including backend rejection and ownership paths.
                for _ in 0..2 {
                    exercise_with_headroom(&case).expect("bounded COSE operations");
                }
            })
            .expect("bounded thread must start");
        worker.join().expect("bounded operations must not panic");
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::stack_contract::{exercise_with_headroom, fixture};
    use wasm_bindgen_test::wasm_bindgen_test;

    macro_rules! case {
        ($name:ident, $selected:literal) => {
            #[wasm_bindgen_test]
            fn $name() {
                let case = fixture($selected).expect("committed public test fixture");
                for _ in 0..2 {
                    exercise_with_headroom(&case).expect("bounded WASM COSE operations");
                }
            }
        };
    }

    case!(esp256_preserves_the_stack_contract, "esp256");
    case!(es256_preserves_the_stack_contract, "es256");
    case!(esp384_preserves_the_stack_contract, "esp384");
    case!(esp512_preserves_the_stack_contract, "esp512");
}
