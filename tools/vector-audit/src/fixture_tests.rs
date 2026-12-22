// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{Sign1Suite, VectorFile, SIGN1_FILE};
use std::path::Path;

#[test]
fn reject_incomplete_and_unknown_vector_data() -> std::io::Result<()> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(SIGN1_FILE);
    let input = std::fs::read_to_string(path)?;
    assert!(Sign1Suite::decode(input.as_bytes()).is_ok());
    for marker in ["node_open_ssl_rfc8032", "private_key_seed_hex", "cases"] {
        let changed = input.replacen(marker, "unrecognized", 1);
        assert!(Sign1Suite::decode(changed.as_bytes()).is_err());
    }
    assert!(Sign1Suite::decode(&[]).is_err());
    Ok(())
}
