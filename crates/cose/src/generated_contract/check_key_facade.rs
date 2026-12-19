// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

const _: fn(&CoseKey) -> Result<Zeroizing<Vec<u8>>, CoseError> = self::cose_key_to_vec;
const _: fn(&CoseKey) -> Result<Zeroizing<Vec<u8>>, CoseError> = self::cose_key_to_public_vec;
type CheckCoseKeyFromPublicBytes = fn(Algorithm, &[u8]) -> Result<CoseKey, CoseError>;
const _: CheckCoseKeyFromPublicBytes = self::cose_key_from_public_bytes;
type CheckCoseKeyFromPublicBytesWithEncoding =
    fn(Algorithm, &[u8], CoseEc2PointEncoding) -> Result<CoseKey, CoseError>;
const _: CheckCoseKeyFromPublicBytesWithEncoding = self::cose_key_from_public_bytes_with_encoding;
type CheckCoseKeyFromSignaturePublicBytes =
    fn(CoseSignatureAlgorithm, &[u8]) -> Result<CoseKey, CoseError>;
const _: CheckCoseKeyFromSignaturePublicBytes = self::cose_key_from_signature_public_bytes;
type CheckCoseKeyFromSignaturePublicBytesWithEncoding =
    fn(CoseSignatureAlgorithm, &[u8], CoseEc2PointEncoding) -> Result<CoseKey, CoseError>;
const _: CheckCoseKeyFromSignaturePublicBytesWithEncoding =
    self::cose_key_from_signature_public_bytes_with_encoding;
const _: fn(&CoseKey) -> Result<Vec<u8>, CoseError> = self::cose_key_to_public_bytes;
type CheckCoseKeyFromPrivateBytes =
    fn(Algorithm, &[u8], Option<&[u8]>) -> Result<CoseKey, CoseError>;
const _: CheckCoseKeyFromPrivateBytes = self::cose_key_from_private_bytes;
type CheckCoseKeyFromSignaturePrivateBytes =
    fn(CoseSignatureAlgorithm, &[u8], Option<&[u8]>) -> Result<CoseKey, CoseError>;
const _: CheckCoseKeyFromSignaturePrivateBytes = self::cose_key_from_signature_private_bytes;
const _: fn(&CoseKey) -> Result<Zeroizing<Vec<u8>>, CoseError> = self::cose_key_to_private_bytes;
