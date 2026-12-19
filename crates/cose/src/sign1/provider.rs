// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed signing-provider boundary for non-exportable platform keys.

use reallyme_crypto::core::Algorithm;
use zeroize::Zeroizing;

use crate::algorithm::CoseSignatureAlgorithm;
use crate::CoseError;

/// Compatibility name for the shared schema-defined error owner.
pub type CoseSignerError = CoseError;

include!("../generated_contract/callback_cose_signer.rs");
