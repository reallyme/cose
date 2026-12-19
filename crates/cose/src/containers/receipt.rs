// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Closed compatibility view generated from the protobuf selector.
pub use crate::generated_contract::EndEntityIntegrity;

/// Header origin and cryptographic integrity, independently of certificate trust.
pub use crate::generated_contract::HeaderProvenance;

/// Authenticated byte owners and actual verification context, released on success only.
///
/// This receipt establishes a signature under the supplied capability. It is
/// never an independent certificate-path, authority, freshness or schema verdict.
/// Identifying bytes are wiped on drop; formatting, cloning and serialization
/// are deliberately unavailable.
pub use crate::generated_contract::VerifiedContainer;
