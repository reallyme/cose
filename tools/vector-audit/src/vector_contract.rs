// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// @generated from vectors.proto by scripts/generate_cose_contract.mjs.

pub(crate) trait VectorFile: Sized {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error>;
}

#[derive(serde::Deserialize)]
pub(crate) struct Sign1Suite {
    pub(crate) cases: Vec<Sign1Case>,
}

impl VectorFile for Sign1Suite {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct Sign1Case {
    pub(crate) id: String,
    pub(crate) operation: String,
    pub(crate) algorithm: String,
    pub(crate) kid_hex: String,
    pub(crate) public_key_hex: String,
    pub(crate) private_key_seed_hex: String,
    pub(crate) payload_hex: String,
    pub(crate) external_aad_hex: Option<String>,
    pub(crate) protected_type: Option<String>,
    pub(crate) x5chain_der_hex: Option<CertificateChain>,
    pub(crate) cose_sign1_hex: String,
    pub(crate) expected_error: Option<String>,
    pub(crate) provenance: Option<Provenance>,
}

#[derive(serde::Deserialize)]
#[serde(transparent)]
pub(crate) struct CertificateChain {
    pub(crate) certificates: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize)]
pub(crate) enum Provenance {
    #[serde(rename = "node_open_ssl_rfc8032")]
    NodeOpenSslRfc8032,
}

#[derive(serde::Deserialize)]
pub(crate) struct KeySuite {
    pub(crate) cases: Vec<KeyCase>,
}

impl VectorFile for KeySuite {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct KeyCase {
    pub(crate) id: String,
    pub(crate) algorithm: String,
    pub(crate) public_key_hex: String,
    pub(crate) cose_key_hex: String,
    pub(crate) kid_hex: String,
    pub(crate) multikey: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct NegativeKeySuite {
    pub(crate) cases: Vec<NegativeKeyCase>,
}

impl VectorFile for NegativeKeySuite {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct NegativeKeyCase {
    pub(crate) id: String,
    pub(crate) public_key_hex: String,
    pub(crate) cose_key_hex: String,
    pub(crate) expected_error: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct PqSign1Suite {
    pub(crate) cases: Vec<PqSign1Case>,
}

impl VectorFile for PqSign1Suite {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct PqSign1Case {
    pub(crate) id: String,
    pub(crate) operation: String,
    pub(crate) algorithm: String,
    pub(crate) kid_hex: String,
    pub(crate) public_key_hex: String,
    pub(crate) private_key_seed_hex: String,
    pub(crate) payload_hex: String,
    pub(crate) cose_sign1_hex: String,
    pub(crate) expected_error: Option<String>,
}

#[derive(serde::Deserialize)]
pub(crate) struct PqKeySuite {
    pub(crate) cases: Vec<PqKeyCase>,
}

impl VectorFile for PqKeySuite {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct PqKeyCase {
    pub(crate) id: String,
    pub(crate) algorithm: String,
    pub(crate) private_key_seed_hex: String,
    pub(crate) public_key_hex: String,
    pub(crate) cose_key_hex: String,
    pub(crate) multikey: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct EncryptSuite {
    pub(crate) cases: Vec<EncryptCase>,
}

impl VectorFile for EncryptSuite {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct EncryptCase {
    pub(crate) id: String,
    pub(crate) kem_algorithm: String,
    pub(crate) mode: String,
    pub(crate) content_algorithm: String,
    pub(crate) private_key_seed_hex: String,
    pub(crate) public_key_hex: String,
    pub(crate) recipient_kid_hex: String,
    pub(crate) encapsulation_randomness_hex: String,
    pub(crate) iv_hex: String,
    pub(crate) cek_hex: String,
    pub(crate) plaintext_hex: String,
    pub(crate) external_aad_hex: String,
    pub(crate) supp_priv_info_hex: String,
    pub(crate) supp_priv_info_present: Option<bool>,
    pub(crate) cose_encrypt_hex: String,
}

#[derive(serde::Deserialize)]
pub(crate) struct Manifest {
    pub(crate) suites: Vec<ManifestSuite>,
}

impl VectorFile for Manifest {
    fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct ManifestSuite {
    pub(crate) id: String,
    pub(crate) path: String,
    pub(crate) case_count: u64,
    pub(crate) sha256: String,
}
