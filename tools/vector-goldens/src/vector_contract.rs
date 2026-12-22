// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// @generated from vectors.proto by scripts/generate_cose_contract.mjs.

#[derive(serde::Deserialize, serde::Serialize)]
pub(crate) struct Sign1Suite {
    pub(crate) schema: String,
    pub(crate) suite: String,
    pub(crate) cases: Vec<Sign1Case>,
}

impl Sign1Suite {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

impl Sign1Suite {
    pub(crate) fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
pub(crate) struct Sign1Case {
    pub(crate) id: String,
    pub(crate) operation: String,
    pub(crate) algorithm: String,
    pub(crate) kid_hex: String,
    pub(crate) public_key_hex: String,
    pub(crate) private_key_seed_hex: String,
    pub(crate) payload_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) external_aad_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) protected_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) x5chain_der_hex: Option<CertificateChain>,
    pub(crate) cose_sign1_hex: String,
    pub(crate) expected_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) provenance: Option<Provenance>,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(transparent)]
pub(crate) struct CertificateChain {
    pub(crate) certificates: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub(crate) enum Provenance {
    #[serde(rename = "node_open_ssl_rfc8032")]
    NodeOpenSslRfc8032,
}

#[derive(serde::Serialize)]
pub(crate) struct PqSign1Suite {
    pub(crate) schema: String,
    pub(crate) suite: String,
    pub(crate) note: String,
    pub(crate) cases: Vec<PqSign1Case>,
}

impl PqSign1Suite {
    pub(crate) fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

#[derive(serde::Serialize)]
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

#[derive(serde::Serialize)]
pub(crate) struct PqKeySuite {
    pub(crate) schema: String,
    pub(crate) suite: String,
    pub(crate) note: String,
    pub(crate) cases: Vec<PqKeyCase>,
}

impl PqKeySuite {
    pub(crate) fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

#[derive(serde::Serialize)]
pub(crate) struct PqKeyCase {
    pub(crate) id: String,
    pub(crate) algorithm: String,
    pub(crate) private_key_seed_hex: String,
    pub(crate) public_key_hex: String,
    pub(crate) cose_key_hex: String,
    pub(crate) multikey: String,
}

#[derive(serde::Serialize)]
pub(crate) struct EncryptSuite {
    pub(crate) schema: String,
    pub(crate) suite: String,
    pub(crate) note: String,
    pub(crate) cases: Vec<EncryptCase>,
}

impl EncryptSuite {
    pub(crate) fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

#[derive(serde::Serialize)]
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) supp_priv_info_present: Option<bool>,
    pub(crate) cose_encrypt_hex: String,
}
