// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{repository_root, RegenerateError, Suite, VECTOR_PATH};

#[test]
fn sign1_round_trip_preserves_omitted_fields_nulls_and_arrays() -> Result<(), RegenerateError> {
    let bytes =
        std::fs::read(repository_root().join(VECTOR_PATH)).map_err(|_| RegenerateError::Read)?;
    let suite = Suite::decode(&bytes).map_err(|_| RegenerateError::JsonDecode)?;
    let encoded = suite.encode().map_err(|_| RegenerateError::JsonEncode)?;
    assert!(encoded == bytes);
    Ok(())
}
