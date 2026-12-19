// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{independent_verify, Algorithm, AuditResult};

#[test]
fn ed25519_oracle_rejects_identity_point_forgery() -> AuditResult<()> {
    // A permissive Ed25519 verifier accepts R = identity, S = 0 under
    // A = identity for every message. Such a key provides no authentication.
    let mut public_key = [0_u8; 32];
    public_key[0] = 1;
    let mut signature = [0_u8; 64];
    signature[0] = 1;
    for message in [b"first message".as_slice(), b"different message".as_slice()] {
        assert!(!independent_verify(
            Algorithm::Ed25519,
            &public_key,
            message,
            &signature
        )?);
    }
    Ok(())
}

#[test]
fn happy_sign1_audit_rejects_mismatched_attached_payload() {
    use super::{audit_happy_sign1, AuditReason, ParsedSign1, Sign1Case};
    use ciborium::value::Value;

    let case = Sign1Case {
        id: "attached-mismatch".to_owned(),
        operation: "verify_attached".to_owned(),
        algorithm: "Ed25519".to_owned(),
        kid_hex: "01".to_owned(),
        public_key_hex: String::new(),
        private_key_seed_hex: String::new(),
        payload_hex: "deadbeef".to_owned(),
        external_aad_hex: None,
        protected_type: None,
        x5chain_der_hex: None,
        cose_sign1_hex: String::new(),
        expected_error: None,
        provenance: None,
    };
    let parsed = ParsedSign1 {
        protected_bytes: Vec::new(),
        protected_map: vec![
            (Value::from(1), Value::from(-19)),
            (Value::from(4), Value::Bytes(vec![1])),
        ],
        unprotected_map: Vec::new(),
        payload: Some(b"tampered".to_vec()),
        signature: vec![0_u8; 64],
    };
    let result = audit_happy_sign1(&case, Algorithm::Ed25519, &[1], b"expected", &parsed, true);
    assert_eq!(
        result.err().map(|err| err.reason),
        Some(AuditReason::AttachedPayloadMismatch)
    );
}
