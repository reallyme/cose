// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from CoseErrorReason in cose.proto.

package me.really.cose

/** A stable protobuf reason code. Unknown code values survive transport. */
@JvmInline
public value class CoseErrorReason(
    public val number: Int,
) {
    public companion object {
        public val UNSPECIFIED: CoseErrorReason = CoseErrorReason(0)
        public val COMMON_CBOR: CoseErrorReason = CoseErrorReason(100)
        public val COMMON_INVALID_FORMAT: CoseErrorReason = CoseErrorReason(101)
        public val COMMON_RESOURCE_LIMIT_EXCEEDED: CoseErrorReason = CoseErrorReason(102)
        public val COMMON_NON_CANONICAL_CBOR: CoseErrorReason = CoseErrorReason(103)
        public val COMMON_UNEXPECTED_CBOR_TAG: CoseErrorReason = CoseErrorReason(104)
        public val COMMON_DUPLICATE_MAP_LABEL: CoseErrorReason = CoseErrorReason(105)
        public val COMMON_MALFORMED_PROTOBUF: CoseErrorReason = CoseErrorReason(120)
        public val COMMON_MALFORMED_JSON: CoseErrorReason = CoseErrorReason(121)
        public val COMMON_INVALID_PARAMETER: CoseErrorReason = CoseErrorReason(130)
        public val COMMON_INVALID_LENGTH: CoseErrorReason = CoseErrorReason(131)
        public val COMMON_INVALID_ENCODING: CoseErrorReason = CoseErrorReason(132)
        public val COMMON_MISSING_PROTECTED_ALGORITHM: CoseErrorReason = CoseErrorReason(133)
        public val COMMON_AUTHENTICATION_FAILED: CoseErrorReason = CoseErrorReason(134)
        public val COMMON_UNSUPPORTED_ALGORITHM: CoseErrorReason = CoseErrorReason(200)
        public val PROVIDER_UNAVAILABLE: CoseErrorReason = CoseErrorReason(201)
        public val PROVIDER_UNSUPPORTED_THUMBPRINT_ALGORITHM: CoseErrorReason = CoseErrorReason(202)
        public val COMMON_CRYPTO_FAILED: CoseErrorReason = CoseErrorReason(300)
        public val BACKEND_INTERNAL: CoseErrorReason = CoseErrorReason(301)
        public val BACKEND_RESOURCE_LIMIT_EXCEEDED: CoseErrorReason = CoseErrorReason(302)
        public val SIGN1_KID_KEY_MISMATCH: CoseErrorReason = CoseErrorReason(400)
        public val SIGN1_MISSING_PAYLOAD: CoseErrorReason = CoseErrorReason(401)
        public val SIGN1_MISSING_KID: CoseErrorReason = CoseErrorReason(402)
        public val SIGN1_KEY_NOT_RESOLVED: CoseErrorReason = CoseErrorReason(403)
        public val SIGN1_UNSUPPORTED_CRITICAL_HEADER: CoseErrorReason = CoseErrorReason(410)
        public val SIGN1_UNPROTECTED_HEADER_NOT_ALLOWED: CoseErrorReason = CoseErrorReason(411)
        public val SIGN1_INVALID_SIGNATURE: CoseErrorReason = CoseErrorReason(420)
        public val SIGN1_MISSING_PRIVATE_KEY: CoseErrorReason = CoseErrorReason(421)
        public val SIGN1_INVALID_SIGNATURE_ENCODING: CoseErrorReason = CoseErrorReason(422)
        public val KEY_MISSING_KEY_MATERIAL: CoseErrorReason = CoseErrorReason(500)
        public val KEY_INVALID_KEY_MATERIAL: CoseErrorReason = CoseErrorReason(501)
        public val KEY_INVALID_LENGTH: CoseErrorReason = CoseErrorReason(502)
        public val KEY_ALGORITHM_MISMATCH: CoseErrorReason = CoseErrorReason(503)
        public val MULTIKEY_INVALID_MULTIKEY: CoseErrorReason = CoseErrorReason(600)
        public val ENCRYPT_MISSING_CIPHERTEXT: CoseErrorReason = CoseErrorReason(700)
        public val ENCRYPT_INVALID_IV: CoseErrorReason = CoseErrorReason(701)
        public val ENCRYPT_INVALID_RECIPIENT: CoseErrorReason = CoseErrorReason(702)
        public val ENCRYPT_MISSING_ENCAPSULATED_KEY: CoseErrorReason = CoseErrorReason(703)
        public val ENCRYPT_INVALID_ENCAPSULATED_KEY: CoseErrorReason = CoseErrorReason(704)
        public val ENCRYPT_AUTHENTICATION_FAILED: CoseErrorReason = CoseErrorReason(720)
        public val ENCRYPT_KEY_UNWRAP_FAILED: CoseErrorReason = CoseErrorReason(721)
        public val ENCRYPT_KID_MISMATCH: CoseErrorReason = CoseErrorReason(730)
        public val ENCRYPT_MISSING_KID: CoseErrorReason = CoseErrorReason(731)
        public val ENCRYPT_UNPROTECTED_HEADER_NOT_ALLOWED: CoseErrorReason = CoseErrorReason(740)
        public val MAC0_DETACHED_PAYLOAD_REQUIRED: CoseErrorReason = CoseErrorReason(809)
        public val MAC0_INVALID_TAG_LENGTH: CoseErrorReason = CoseErrorReason(810)
        public val CONTAINER_PROFILE: CoseErrorReason = CoseErrorReason(905)
        public val CONTAINER_CERTIFICATE_VALIDATION: CoseErrorReason = CoseErrorReason(909)
        public val CONTAINER_CERTIFICATE_MISMATCH: CoseErrorReason = CoseErrorReason(910)
        public val CONTAINER_THUMBPRINT_LENGTH: CoseErrorReason = CoseErrorReason(912)
        public val CONTAINER_SIGNING_INPUT: CoseErrorReason = CoseErrorReason(915)

        public val INVALID_FORMAT: CoseErrorReason = COMMON_INVALID_FORMAT
        public val RESOURCE_LIMIT: CoseErrorReason = COMMON_RESOURCE_LIMIT_EXCEEDED
        public val BACKEND_FAILURE: CoseErrorReason = BACKEND_INTERNAL
        public val INVALID_SIGNATURE: CoseErrorReason = SIGN1_INVALID_SIGNATURE
        public val INVALID_SIGNATURE_ENCODING: CoseErrorReason = SIGN1_INVALID_SIGNATURE_ENCODING
    }
}

/** Exact COSE registrations supported by the mobile Sign1 facade. */
public enum class CoseSign1Algorithm(
    internal val selector: Int,
) {
    ES256(201),
    ML_DSA_44(1000),
    ML_DSA_65(1010),
    ML_DSA_87(1020),
}
