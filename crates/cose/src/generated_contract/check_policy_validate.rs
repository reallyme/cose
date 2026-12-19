// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

const _: fn() -> CosePolicy = CosePolicy::new;
const _: fn(&CosePolicy) -> &ContractPolicy = CosePolicy::contract;
const _: fn(ContractPolicy) -> Result<CosePolicy, crate::CoseError> = CosePolicy::from_contract;
const _: fn(&CosePolicy) -> bool = CosePolicy::require_kid;
const _: fn(&CosePolicy) -> usize = CosePolicy::max_cose_sign1_bytes;
const _: fn(&CosePolicy) -> usize = CosePolicy::max_detached_payload_bytes;
const _: fn(&CosePolicy) -> bool = CosePolicy::require_tagged_sign1;
const _: fn(&CosePolicy) -> bool = CosePolicy::allow_unprotected_x5chain;
#[cfg(feature = "cose-crypto")]
const _: fn(&CosePolicy) -> Option<&CoseType> = CosePolicy::expected_type;
const _: fn(CosePolicy, bool) -> CosePolicy = CosePolicy::with_require_kid;
type CheckCosePolicyAllowAlgorithm = fn(CosePolicy, Algorithm) -> Result<CosePolicy, CoseError>;
const _: CheckCosePolicyAllowAlgorithm = CosePolicy::allow_algorithm;
type CheckCosePolicyAllowCoseAlgorithm =
    fn(CosePolicy, CoseSignatureAlgorithm) -> Result<CosePolicy, CoseError>;
const _: CheckCosePolicyAllowCoseAlgorithm = CosePolicy::allow_cose_algorithm;
const _: fn(CosePolicy) -> CosePolicy = CosePolicy::allow_any_algorithm;
const _: fn(CosePolicy, usize) -> CosePolicy = CosePolicy::with_max_cose_sign1_bytes;
const _: fn(CosePolicy, usize) -> CosePolicy = CosePolicy::with_max_detached_payload_bytes;
const _: fn(CosePolicy, bool) -> CosePolicy = CosePolicy::with_require_tagged_sign1;
const _: fn(CosePolicy, bool) -> CosePolicy = CosePolicy::with_allow_unprotected_x5chain;
#[cfg(feature = "cose-crypto")]
const _: fn(CosePolicy, CoseType) -> CosePolicy = CosePolicy::with_expected_type;
