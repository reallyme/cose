// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // An unresolvable kid exercises the early fail-closed path; a resolver
    // that echoes attacker-controlled bytes as the public key drives the
    // full pipeline: header policy, signature re-encoding, backend verify.
    let _ = reallyme_cose::cose_verify1(data, |_, _| None);
    let _ = reallyme_cose::cose_verify1(data, |_, kid| Some(kid.to_vec()));

    if let Some((split_bytes, rest)) = data.split_first_chunk::<2>() {
        let split = usize::from(u16::from_le_bytes(*split_bytes)) % rest.len().saturating_add(1);
        let (cose_bytes, payload) = rest.split_at(split);
        let _ = reallyme_cose::cose_verify1_detached(cose_bytes, payload, |_, _| None);
        let _ =
            reallyme_cose::cose_verify1_detached(cose_bytes, payload, |_, kid| Some(kid.to_vec()));
    }
});
