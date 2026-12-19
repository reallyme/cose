// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from cose.proto. Regenerate with scripts/generate_cose_contract.mjs.

#[cfg(feature = "cose-crypto")]
const _: fn(crate::containers::ContainerError) -> crate::error::CoseError = core::convert::identity;
#[cfg(feature = "cose-crypto")]
const _: fn(
    crate::containers::ContainerErrorReason,
) -> reallyme_cose_proto::generated::proto::reallyme::cose::v1::CoseErrorReason =
    core::convert::identity;
#[cfg(feature = "cose-crypto")]
const _: fn(crate::containers::PeerCurve) -> super::CoseCurve = core::convert::identity;
#[cfg(feature = "cose-crypto")]
const _: fn(crate::containers::PeerPointEncoding) -> super::CosePointEncoding =
    core::convert::identity;
#[cfg(feature = "cose-crypto")]
const _: fn(crate::containers::SignatureRegistration) -> super::CoseSignatureAlgorithm =
    core::convert::identity;
#[cfg(feature = "cose-crypto")]
const _: fn(crate::iso18013::Iso18013SignatureAlgorithm) -> super::CoseSignatureAlgorithm =
    core::convert::identity;
#[cfg(feature = "cose-crypto")]
const _: fn(crate::iso18013::Iso18013SignatureCurve) -> super::CoseCurve = core::convert::identity;
#[cfg(feature = "cose-crypto")]
const _: fn(crate::iso18013::Iso18013SignatureSuite) -> super::SignatureSuite =
    core::convert::identity;
#[cfg(feature = "cose-crypto")]
const _: fn(crate::iso18013::Iso18013Sign1Limits) -> super::ContainerLimits =
    core::convert::identity;
const _: fn(crate::key::CoseEc2PointEncoding) -> super::CosePointEncoding = core::convert::identity;
#[cfg(feature = "cose-crypto")]
const _: fn(crate::mac0::CoseMac0Error) -> crate::error::CoseError = core::convert::identity;
#[cfg(feature = "cose-crypto")]
const _: fn(
    crate::mac0::CoseMac0ErrorReason,
) -> reallyme_cose_proto::generated::proto::reallyme::cose::v1::CoseErrorReason =
    core::convert::identity;
#[cfg(feature = "cose-crypto")]
const _: fn(crate::mac0::CoseMac0Limits) -> super::ContainerLimits = core::convert::identity;
const _: fn(
    crate::policy::typ::CoseType,
) -> reallyme_cose_proto::generated::proto::reallyme::cose::v1::cose_type::Value =
    core::convert::identity;
#[cfg(feature = "cose-crypto")]
const _: fn(crate::sign1::CoseSignerError) -> crate::error::CoseError = core::convert::identity;
#[cfg(feature = "wire")]
const _: fn(
    crate::wire::CoseAgreementCurve,
) -> reallyme_cose_proto::generated::proto::reallyme::cose::v1::CoseNamedCurve =
    core::convert::identity;
#[cfg(feature = "wire")]
const _: fn(
    crate::wire::CoseSignatureRegistration,
) -> reallyme_cose_proto::generated::proto::reallyme::cose::v1::CoseSignatureAlgorithm =
    core::convert::identity;
#[cfg(feature = "wire")]
const _: fn(
    crate::wire::CoseErrorProto,
) -> reallyme_cose_proto::generated::proto::reallyme::cose::v1::CoseError = core::convert::identity;
