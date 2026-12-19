// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

const _: fn(&CoseMlKemDecryptRequest<'_>) -> Result<DecryptedCoseEncrypt, CoseError> =
    self::cose_decrypt_ml_kem;
type CheckCoseDecryptMlKemWithExternalAad =
    fn(&CoseMlKemDecryptRequest<'_>, &[u8]) -> Result<DecryptedCoseEncrypt, CoseError>;
const _: CheckCoseDecryptMlKemWithExternalAad = self::cose_decrypt_ml_kem_with_external_aad;
