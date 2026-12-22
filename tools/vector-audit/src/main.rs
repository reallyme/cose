// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

//! COSE-layer audit for committed conformance vectors.
//!
//! This binary intentionally does not depend on `reallyme-cose`,
//! `reallyme-crypto`, or `reallyme-codec`. Its CBOR parsing, COSE structure,
//! KDF, key-wrap, and Multikey checks are independent from production. Direct
//! RustCrypto dependencies provide the primitive oracle; primitive ACVP and
//! adversarial conformance remain owned by `reallyme-crypto`.

use std::collections::HashSet;
use std::fmt::{Display, Formatter, Write};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ciborium::value::Value;
use ciborium::{de::from_reader, ser::into_writer};
use thiserror::Error;

mod ml_kem_encrypt;
mod pq;
mod vector_contract;
mod verify_manifest;

use vector_contract::{
    EncryptSuite, KeyCase, KeySuite, Manifest, NegativeKeyCase, NegativeKeySuite, Provenance,
    Sign1Case, Sign1Suite, VectorFile,
};

const CASE_ID_BYTES: usize = 96;
const CASE_ID_BYTES_U8: u8 = 96;
const SIGN1_FILE: &str = "vectors/cose-sign1.json";
const KEY_FILE: &str = "vectors/cose-key.json";
const NEGATIVE_KEY_FILE: &str = "vectors/cose-key-negative.json";
const ML_KEM_ENCRYPT_FILE: &str = "vectors/cose-encrypt-ml-kem.json";
const MANIFEST_FILE: &str = "vectors/manifest.json";

include!("audit_types.rs");
include!("run_audit.rs");
include!("verify_signatures.rs");
include!("audit_utilities.rs");

#[cfg(test)]
mod fixture_tests {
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
}
