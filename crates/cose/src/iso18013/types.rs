// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

/// Role-specific ISO authentication content; external AAD is always empty.
pub use crate::generated_contract::Iso18013Sign1Content;

/// Compatibility name for the shared byte-limit contract.
pub use crate::containers::ContainerLimits as Iso18013Sign1Limits;

/// Inputs for explicitly authorized ISO/IEC 18013-5:2021 Sign1 verification.
///
/// Original input owners remain responsible for clearing sensitive data. The
/// verifier wipes all owned decoding and authentication-structure copies.
pub use crate::generated_contract::Iso18013Sign1Request;

/// Authenticated ISO Sign1 metadata and optional attached issuer payload.
///
/// Contains no unprotected header hints or certificate-trust assertions. All
/// owned identifier, header, and payload bytes wipe on drop. No formatting,
/// cloning, or serialization implementations expose identifying content.
pub use crate::generated_contract::VerifiedIso18013Sign1;
