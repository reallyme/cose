// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited

// SPDX-License-Identifier: MIT OR Apache-2.0

/// Compatibility name for the shared byte-limit contract.
pub use crate::containers::ContainerLimits as CoseMac0Limits;

/// Explicit inputs to detached MAC verification; an empty allowlist rejects all.
///
/// Borrowed input owners remain responsible for wiping PII. The verifier wipes
/// its decoded copies and MAC_structure, including on authentication failure.
pub use crate::generated_contract::CoseMac0VerifyRequest;

/// Authenticated Mac0 metadata, released only after successful verification.
///
/// Contains neither payload nor key material, and never exposes unprotected
/// headers. Metadata can contain identifiers, so it is wiped on drop and has
/// no formatting, cloning, or serialization implementations.
pub use crate::generated_contract::VerifiedDetachedCoseMac0;
