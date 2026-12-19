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

public object CoseSign1 {
    /** Sign attached content with the enrolled ES256 key. */
    @JvmOverloads
    @Throws(CoseException::class)
    public fun sign(
        payload: ByteArray,
        keyId: ByteArray,
        signer: CoseES256Signer,
        externalAad: ByteArray = ByteArray(0),
        tagged: Boolean = false,
    ): ByteArray =
        Sign1Operations
            .create(
                CoseSign1Algorithm.ES256,
                payload,
                keyId,
                signer.publicKeyX963,
                externalAad,
                tagged,
                signer::sign,
            )

    /** Sign attached or detached content with the enrolled ES256 key. */
    @JvmOverloads
    @Throws(CoseException::class)
    public fun sign(
        payload: ByteArray,
        keyId: ByteArray,
        signer: CoseES256Signer,
        options: CoseSign1Options,
        externalAad: ByteArray = ByteArray(0),
    ): ByteArray =
        prepare(payload, keyId, signer.publicKeyX963, CoseSign1Algorithm.ES256, externalAad, options)
            .use { prepared -> Sign1Operations.complete(prepared, signer::sign) }

    /** Authenticate attached ES256 content against the trusted key and expected key ID. */
    @JvmOverloads
    @Throws(CoseException::class)
    public fun verify(
        encoded: ByteArray,
        publicKeyX963: ByteArray,
        expectedKeyId: ByteArray,
        externalAad: ByteArray = ByteArray(0),
        requireUntagged: Boolean = true,
        requireLowS: Boolean = true,
    ): ByteArray =
        Sign1Operations
            .verify(
                CoseSign1Algorithm.ES256,
                encoded,
                publicKeyX963,
                expectedKeyId,
                externalAad,
                requireUntagged,
                requireLowS,
            )

    /** Derive the SHA-256 identifier of the canonical ES256 COSE_Key. */
    @Throws(CoseException::class)
    public fun deriveKeyId(publicKeyX963: ByteArray): ByteArray = deriveKeyId(CoseSign1Algorithm.ES256, publicKeyX963)

    /** Sign attached content with the enrolled ML-DSA key. */
    @Throws(CoseException::class)
    public fun signMLDSA(
        payload: ByteArray,
        keyId: ByteArray,
        algorithm: CoseMLDSAAlgorithm,
        signer: CoseMLDSASigner,
        externalAad: ByteArray = ByteArray(0),
        tagged: Boolean = false,
    ): ByteArray =
        Sign1Operations
            .create(
                algorithm.mobileAlgorithm,
                payload,
                keyId,
                signer.publicKey,
                externalAad,
                tagged,
                signer::sign,
            )

    /** Sign attached or detached content with the enrolled ML-DSA key. */
    @JvmOverloads
    @Throws(CoseException::class)
    public fun signMLDSA(
        payload: ByteArray,
        keyId: ByteArray,
        algorithm: CoseMLDSAAlgorithm,
        signer: CoseMLDSASigner,
        options: CoseSign1Options,
        externalAad: ByteArray = ByteArray(0),
    ): ByteArray =
        prepare(payload, keyId, signer.publicKey, algorithm.mobileAlgorithm, externalAad, options)
            .use { prepared -> Sign1Operations.complete(prepared, signer::sign) }

    /** Authenticate attached ML-DSA content against the trusted key and expected key ID. */
    @Throws(CoseException::class)
    public fun verifyMLDSA(
        encoded: ByteArray,
        publicKey: ByteArray,
        expectedKeyId: ByteArray,
        algorithm: CoseMLDSAAlgorithm,
        externalAad: ByteArray = ByteArray(0),
        requireUntagged: Boolean = true,
    ): ByteArray =
        Sign1Operations
            .verify(
                algorithm.mobileAlgorithm,
                encoded,
                publicKey,
                expectedKeyId,
                externalAad,
                requireUntagged,
                false,
            )

    /** Derive the SHA-256 identifier of the canonical ML-DSA COSE_Key. */
    @Throws(CoseException::class)
    public fun deriveMLDSAKeyId(algorithm: CoseMLDSAAlgorithm, publicKey: ByteArray): ByteArray =
        deriveKeyId(algorithm.mobileAlgorithm, publicKey)

    /** Derive the canonical key identifier for an exact registration. */
    @Throws(CoseException::class)
    public fun deriveKeyId(algorithm: CoseSign1Algorithm, publicKey: ByteArray): ByteArray =
        Sign1Operations.deriveKeyId(algorithm, publicKey)

    /** Prepare an owned snapshot for external signing. */
    @JvmOverloads
    @Throws(CoseException::class)
    public fun prepare(
        payload: ByteArray,
        keyId: ByteArray,
        publicKey: ByteArray,
        algorithm: CoseSign1Algorithm = CoseSign1Algorithm.ES256,
        externalAad: ByteArray = ByteArray(0),
        options: CoseSign1Options = CoseSign1Options(),
    ): CosePreparedSign1 = prepareSign1(payload, keyId, publicKey, algorithm, externalAad, options)

    /** Sign with a P-256 private scalar or a pure ML-DSA seed. Assembly verifies the enrolled public key. */
    @JvmOverloads
    @Throws(CoseException::class)
    public fun signWithCrypto(
        payload: ByteArray,
        keyId: ByteArray,
        publicKey: ByteArray,
        secretKey: ByteArray,
        algorithm: CoseSign1Algorithm = CoseSign1Algorithm.ES256,
        externalAad: ByteArray = ByteArray(0),
        options: CoseSign1Options = CoseSign1Options(),
    ): ByteArray = Sign1Operations.signWithCrypto(payload, keyId, publicKey, secretKey, algorithm, externalAad, options)

    /** Authenticate attached or detached content and return the protected metadata. */
    @JvmOverloads
    @Throws(CoseException::class)
    public fun verifyWithMetadata(
        encoded: ByteArray,
        publicKey: ByteArray,
        expectedKeyId: ByteArray,
        algorithm: CoseSign1Algorithm = CoseSign1Algorithm.ES256,
        detachedPayload: ByteArray? = null,
        externalAad: ByteArray = ByteArray(0),
        expectedType: CoseSign1Type? = null,
        requireUntagged: Boolean = true,
        requireLowS: Boolean = true,
    ): CoseVerifiedSign1 =
        verifySign1(
            encoded,
            publicKey,
            expectedKeyId,
            algorithm,
            detachedPayload,
            externalAad,
            expectedType,
            requireUntagged,
            requireLowS,
        )
}
