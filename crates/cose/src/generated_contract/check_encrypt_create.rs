// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

const _: fn(&CoseMlKemEncryptRequest<'_>) -> Result<Zeroizing<Vec<u8>>, CoseError> =
    self::cose_encrypt_ml_kem_direct;
type CheckCoseEncryptMlKemDirectWithExternalAad =
    fn(&CoseMlKemEncryptRequest<'_>, &[u8]) -> Result<Zeroizing<Vec<u8>>, CoseError>;
const _: CheckCoseEncryptMlKemDirectWithExternalAad =
    self::cose_encrypt_ml_kem_direct_with_external_aad;
const _: fn(&CoseMlKemEncryptRequest<'_>) -> Result<Zeroizing<Vec<u8>>, CoseError> =
    self::cose_encrypt_ml_kem_key_wrap;
const _: CheckCoseEncryptMlKemDirectWithExternalAad =
    self::cose_encrypt_ml_kem_key_wrap_with_external_aad;
