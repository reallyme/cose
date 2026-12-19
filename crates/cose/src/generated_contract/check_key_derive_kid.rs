// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

const _: fn(&CoseKey) -> Result<Zeroizing<Vec<u8>>, CoseError> =
    self::derive_kid_from_cose_key_public;
