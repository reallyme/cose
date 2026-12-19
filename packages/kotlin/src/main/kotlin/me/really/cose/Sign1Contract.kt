// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from reallyme/cose/v1/cose.proto. Do not edit.

package me.really.cose

internal const val COSE_NATIVE_ABI_VERSION: Int = 6

/** An RFC 9596 protected typ value. */
public sealed interface CoseSign1Type {
    public data class MediaType(public val value: String) : CoseSign1Type

    public data class ContentFormat(public val value: ULong) : CoseSign1Type
}

/** The protected certificate chain contains leaf-first DER. */
public class CoseSign1Options(
    public val detached: Boolean = false,
    public val tagged: Boolean = false,
    public val type: CoseSign1Type? = null,
    public val x5chain: List<ByteArray> = emptyList(),
)

/** Detached payloads are absent. An attached empty payload remains present. Trust is caller-owned. */
public class CoseVerifiedSign1 internal constructor(
    public val payload: ByteArray?,
    public val type: CoseSign1Type?,
    public val x5chain: List<ByteArray>,
)

/** Canonical protobuf registration of an inspected key. Signing support is a separate capability. */
public enum class CoseKeySignatureAlgorithm(public val number: Int) {
    ED25519(100),
    ES256(201),
    ES384(212),
    ES512(222),
    EDDSA(101),
    ESP256(202),
    ESP384(211),
    ESP512(221),
    ECDSA_SECP256K1_SHA256(230),
    ML_DSA_44(1000),
    ML_DSA_65(1010),
    ML_DSA_87(1020),
    PS256(300),
    PS384(301),
    PS512(302),
    RS256(310),
    RS384(311),
    RS512(312),
}

public class CoseException(public val reason: CoseErrorReason) : java.security.GeneralSecurityException() {
    public val reasonNumber: Int get() = reason.number
}

/** Sign the full message with P-256 and SHA-256 and return ASN.1 DER. */
public interface CoseES256Signer {
    public val publicKeyX963: ByteArray

    /** The caller takes ownership of the returned signature and wipes it after use. */
    @Throws(CoseException::class)
    public fun sign(message: ByteArray): ByteArray
}

/** Sign the full message with pure ML-DSA and an empty context and return the raw signature. */
public interface CoseMLDSASigner {
    public val publicKey: ByteArray

    /** The caller takes ownership of the returned signature and wipes it after use. */
    @Throws(CoseException::class)
    public fun sign(message: ByteArray): ByteArray
}
