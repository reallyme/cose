// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

const _: fn() -> CoseSign1EncodeOptions = CoseSign1EncodeOptions::new;
const _: fn() -> CoseSign1EncodeOptions = CoseSign1EncodeOptions::tagged;
const _: fn(&CoseSign1EncodeOptions) -> &crate::api::contract::CoseSign1Options =
    CoseSign1EncodeOptions::contract;
const _: fn(&CoseSign1EncodeOptions) -> bool = CoseSign1EncodeOptions::tag;
const _: fn(&CoseSign1EncodeOptions) -> usize = CoseSign1EncodeOptions::max_cose_sign1_bytes;
const _: fn(&CoseSign1EncodeOptions) -> &[reallyme_cose_proto::SecretBytes] =
    CoseSign1EncodeOptions::x5chain_der;
const _: fn(&CoseSign1EncodeOptions) -> X5ChainHeaderPlacement =
    CoseSign1EncodeOptions::x5chain_header_placement;
const _: fn(&CoseSign1EncodeOptions) -> Option<&CoseType> = CoseSign1EncodeOptions::protected_type;
const _: fn(CoseSign1EncodeOptions, bool) -> CoseSign1EncodeOptions =
    CoseSign1EncodeOptions::with_tag;
const _: fn(CoseSign1EncodeOptions, usize) -> CoseSign1EncodeOptions =
    CoseSign1EncodeOptions::with_max_cose_sign1_bytes;
const _: fn(CoseSign1EncodeOptions, Vec<Vec<u8>>) -> CoseSign1EncodeOptions =
    CoseSign1EncodeOptions::with_x5chain_der;
const _: fn(CoseSign1EncodeOptions, X5ChainHeaderPlacement) -> CoseSign1EncodeOptions =
    CoseSign1EncodeOptions::with_x5chain_header_placement;
const _: fn(CoseSign1EncodeOptions, CoseType) -> CoseSign1EncodeOptions =
    CoseSign1EncodeOptions::with_protected_type;
