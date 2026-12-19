// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

type CheckCertificateValidatorResolve =
    for<'a> fn(
        &'a dyn CertificateValidator,
        &CertificateHeaders<'_>,
        i64,
    ) -> Result<CertificateSelection<'a>, ContainerError>;
const _: CheckCertificateValidatorResolve =
    |provider, headers, algorithm| provider.resolve(headers, algorithm);
