// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckCoseMacKeyNew =
    fn(CoseMacAlgorithm, Zeroizing<Vec<u8>>) -> Result<CoseMacKey, CoseMac0Error>;
const _: CheckCoseMacKeyNew = CoseMacKey::new;
const _: fn(&CoseMacKey) -> CoseMacAlgorithm = CoseMacKey::algorithm;
