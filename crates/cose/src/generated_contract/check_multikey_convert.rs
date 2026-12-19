// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

const _: fn(&CoseKey) -> Result<Zeroizing<String>, CoseError> = self::cose_key_to_multikey;
const _: fn(&str) -> Result<CoseKey, CoseError> = self::multikey_to_cose_key;
