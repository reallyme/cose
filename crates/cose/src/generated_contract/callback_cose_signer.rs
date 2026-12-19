// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckCoseSignerAlgorithm = for<'a> fn(&'a dyn CoseSigner) -> Algorithm;
const _: CheckCoseSignerAlgorithm = |provider| provider.algorithm();
type CheckCoseSignerCoseAlgorithm =
    for<'a> fn(&'a dyn CoseSigner) -> Result<CoseSignatureAlgorithm, CoseSignerError>;
const _: CheckCoseSignerCoseAlgorithm = |provider| provider.cose_algorithm();
type CheckCoseSignerSign =
    for<'a> fn(&'a dyn CoseSigner, &[u8]) -> Result<Zeroizing<Vec<u8>>, CoseSignerError>;
const _: CheckCoseSignerSign = |provider, sig_structure| provider.sign(sig_structure);
