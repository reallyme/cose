// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckBuildSign1SignatureStructure =
    fn(&[u8], &[u8], &[u8], usize) -> Result<Zeroizing<Vec<u8>>, CoseError>;
const _: CheckBuildSign1SignatureStructure = self::build_sign1_signature_structure;
