// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.cose

import me.really.crypto.ReallyMeCrypto
import me.really.crypto.ReallyMeCryptoException
import me.really.crypto.ReallyMeRustNativeProvider
import me.really.crypto.ReallyMeSignatureAlgorithm

public class CoseException(public val reason: CoseErrorReason) : java.security.GeneralSecurityException() {
    public val reasonNumber: Int get() = reason.number
}

/** An enrolled P-256 key that signs the full message with SHA-256 and returns DER. */
public interface CoseES256Signer {
    public val publicKeyX963: ByteArray

    /** The caller takes ownership of the returned signature and wipes it after use. */
    @Throws(CoseException::class)
    public fun sign(message: ByteArray): ByteArray
}

/** Exact COSE registrations for pure ML-DSA as defined in the protobuf contract. */
public enum class CoseMLDSAAlgorithm(internal val selector: Int) {
    ML_DSA_44(1000),
    ML_DSA_65(1010),
    ML_DSA_87(1020),
}

/** Sign the complete COSE Sig_structure using pure ML-DSA and an empty FIPS 204 context. */
public interface CoseMLDSASigner {
    public val publicKey: ByteArray

    /** Returns a raw signature. The caller takes ownership and wipes it after use. */
    @Throws(CoseException::class)
    public fun sign(message: ByteArray): ByteArray
}

public object CoseSign1 {
    private const val MAX_ENVELOPE_BYTES = 65_536
    private const val ES256 = 201
    private const val KEY_ID_BYTES = 32
    private const val SIGNING_SECRET_BYTES = 32

    /** Creates an attached ES256 Sign1 with the caller's enrolled key ID. */
    @JvmOverloads
    @Throws(CoseException::class)
    public fun sign(
        payload: ByteArray,
        keyId: ByteArray,
        signer: CoseES256Signer,
        externalAad: ByteArray = ByteArray(0),
        tagged: Boolean = false,
    ): ByteArray = create(ES256, payload, keyId, signer.publicKeyX963, externalAad, tagged, signer::sign)

    /** Creates an attached Sign1 using the exact ML-DSA registration selected by the caller. */
    @Throws(CoseException::class)
    public fun signMLDSA(
        payload: ByteArray,
        keyId: ByteArray,
        algorithm: CoseMLDSAAlgorithm,
        signer: CoseMLDSASigner,
        externalAad: ByteArray = ByteArray(0),
        tagged: Boolean = false,
    ): ByteArray = create(algorithm.selector, payload, keyId, signer.publicKey, externalAad, tagged, signer::sign)

    /** Returns an authenticated payload. The default profile requires untagged, low-S ES256. */
    @JvmOverloads
    @Throws(CoseException::class)
    public fun verify(
        encoded: ByteArray,
        publicKeyX963: ByteArray,
        expectedKeyId: ByteArray,
        externalAad: ByteArray = ByteArray(0),
        requireUntagged: Boolean = true,
        requireLowS: Boolean = true,
    ): ByteArray = verify(ES256, encoded, publicKeyX963, expectedKeyId, externalAad, requireUntagged, requireLowS)

    /** Authenticates an attached ML-DSA Sign1 and binds it to the caller's trusted key and registration. */
    @Throws(CoseException::class)
    public fun verifyMLDSA(
        encoded: ByteArray,
        publicKey: ByteArray,
        expectedKeyId: ByteArray,
        algorithm: CoseMLDSAAlgorithm,
        externalAad: ByteArray = ByteArray(0),
        requireUntagged: Boolean = true,
    ): ByteArray = verify(algorithm.selector, encoded, publicKey, expectedKeyId, externalAad, requireUntagged, false)

    /** Computes SHA-256 of the canonical public ES256 COSE_Key from the uncompressed P-256 point. */
    @Throws(CoseException::class)
    public fun deriveKeyId(publicKeyX963: ByteArray): ByteArray = deriveKeyId(ES256, publicKeyX963)

    /** Computes SHA-256 of the canonical public ML-DSA COSE_Key for the selected registration. */
    @Throws(CoseException::class)
    public fun deriveMLDSAKeyId(algorithm: CoseMLDSAAlgorithm, publicKey: ByteArray): ByteArray =
        deriveKeyId(algorithm.selector, publicKey)

    /** Derives a key identifier for any supported exact registration. */
    @Throws(CoseException::class)
    public fun deriveKeyId(algorithm: CoseSign1Algorithm, publicKey: ByteArray): ByteArray =
        deriveKeyId(algorithm.selector, publicKey)

    /** Returns a signing snapshot that owns copies of all encoded inputs. */
    @JvmOverloads
    @Throws(CoseException::class)
    public fun prepare(
        payload: ByteArray,
        keyId: ByteArray,
        publicKey: ByteArray,
        algorithm: CoseSign1Algorithm = CoseSign1Algorithm.ES256,
        externalAad: ByteArray = ByteArray(0),
        options: CoseSign1Options = CoseSign1Options(),
    ): CosePreparedSign1 {
        val (typeFlag, typ) = options.type.encodeSign1Type()
        val flags = typeFlag or (if (options.detached) 2 else 0) or (if (options.tagged) 1 else 0)
        val chain = encodeSign1Fields(options.x5chain)
        val packet =
            try {
                encodeSign1Fields(listOf(payload, externalAad, publicKey, keyId, typ, chain, ByteArray(0)))
            } finally {
                chain.fill(0)
            }
        try {
            return CosePreparedSign1(
                algorithm,
                flags,
                packet,
                externalSign1(Sign1Phase.PREPARE, algorithm, flags, packet),
            )
        } catch (error: CoseException) {
            packet.fill(0)
            throw error
        }
    }

    @JvmOverloads
    @Throws(CoseException::class)
    public fun sign(
        payload: ByteArray,
        keyId: ByteArray,
        signer: CoseES256Signer,
        options: CoseSign1Options,
        externalAad: ByteArray = ByteArray(0),
    ): ByteArray =
        prepare(payload, keyId, signer.publicKeyX963, externalAad = externalAad, options = options)
            .use { prepared -> complete(prepared, signer::sign) }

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
            .use { prepared -> complete(prepared, signer::sign) }

    /** Uses a P-256 private scalar or a 32-byte FIPS 204 seed with the Crypto SDK. */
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
    ): ByteArray {
        if (secretKey.size != SIGNING_SECRET_BYTES) throw CoseException(CoseErrorReason.COMMON_INVALID_PARAMETER)
        val cryptoAlgorithm =
            when (algorithm) {
                CoseSign1Algorithm.ES256 -> ReallyMeSignatureAlgorithm.ECDSA_P256_SHA256
                CoseSign1Algorithm.ML_DSA_44 -> ReallyMeSignatureAlgorithm.ML_DSA_44
                CoseSign1Algorithm.ML_DSA_65 -> ReallyMeSignatureAlgorithm.ML_DSA_65
                CoseSign1Algorithm.ML_DSA_87 -> ReallyMeSignatureAlgorithm.ML_DSA_87
            }
        // Finish verifies the provider signature against the caller's enrolled key.
        return prepare(payload, keyId, publicKey, algorithm, externalAad, options).use { prepared ->
            val key = secretKey.copyOf()
            try {
                complete(prepared) { message ->
                    try {
                        if (algorithm != CoseSign1Algorithm.ES256) ReallyMeRustNativeProvider.loadBundledLibrary()
                        ReallyMeCrypto.sign(cryptoAlgorithm, message, key)
                    } catch (_: ReallyMeCryptoException.InvalidInput) {
                        throw CoseException(CoseErrorReason.COMMON_INVALID_PARAMETER)
                    } catch (_: ReallyMeCryptoException) {
                        throw CoseException(CoseErrorReason.PROVIDER_UNAVAILABLE)
                    }
                }
            } finally {
                key.fill(0)
            }
        }
    }

    private fun complete(prepared: CosePreparedSign1, sign: (ByteArray) -> ByteArray): ByteArray {
        val message = prepared.bytesToSign
        try {
            val signature = sign(message)
            try {
                return prepared.finish(signature)
            } finally {
                signature.fill(0)
            }
        } finally {
            message.fill(0)
        }
    }

    /** Verifies an attached or detached Sign1 with an optional expected protected typ. */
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
    ): CoseVerifiedSign1 {
        val (typeFlag, typ) = expectedType.encodeSign1Type()
        val flags =
            typeFlag or (if (detachedPayload != null) 2 else 0) or
                (if (requireUntagged) 4 else 0) or (if (requireLowS) 8 else 0)
        val packet =
            encodeSign1Fields(
                listOf(
                    encoded,
                    externalAad,
                    publicKey,
                    expectedKeyId,
                    typ,
                    ByteArray(0),
                    detachedPayload ?: ByteArray(0),
                ),
            )
        try {
            val result = externalSign1(Sign1Phase.VERIFY, algorithm, flags, packet)
            try {
                return decodeSign1Result(result, detachedPayload != null)
            } finally {
                result.fill(0)
            }
        } finally {
            packet.fill(0)
        }
    }

    private fun deriveKeyId(algorithm: Int, publicKey: ByteArray): ByteArray {
        NativeBridge.requireAvailable()
        return output(KEY_ID_BYTES) { NativeBridge.deriveKidNative(algorithm, publicKey, it) }
    }

    private fun create(
        algorithm: Int,
        payload: ByteArray,
        keyId: ByteArray,
        publicKey: ByteArray,
        externalAad: ByteArray,
        tagged: Boolean,
        sign: (ByteArray) -> ByteArray,
    ): ByteArray {
        NativeBridge.requireAvailable()
        val capacity = NativeBridge.signCapacityNative(algorithm, payload.size)
        checkReceipt(capacity)
        return output(capacity) {
            NativeBridge.createNative(algorithm, payload, externalAad, publicKey, keyId, tagged, NativeSigner(sign), it)
        }
    }

    private fun verify(
        algorithm: Int,
        encoded: ByteArray,
        publicKey: ByteArray,
        expectedKeyId: ByteArray,
        externalAad: ByteArray,
        requireUntagged: Boolean,
        requireLowS: Boolean,
    ): ByteArray {
        if (encoded.size > MAX_ENVELOPE_BYTES) throw CoseException(CoseErrorReason.RESOURCE_LIMIT)
        NativeBridge.requireAvailable()
        return output(encoded.size) {
            NativeBridge
                .verifyNative(
                    algorithm,
                    encoded,
                    externalAad,
                    publicKey,
                    expectedKeyId,
                    requireUntagged,
                    requireLowS,
                    it,
                )
        }
    }

    private inline fun output(capacity: Int, operation: (ByteArray) -> Int): ByteArray {
        val output = ByteArray(capacity)
        try {
            val count = operation(output)
            checkReceipt(count)
            if (count > capacity) throw CoseException(CoseErrorReason.BACKEND_FAILURE)
            return output.copyOf(count)
        } finally {
            output.fill(0)
        }
    }

    private fun checkReceipt(count: Int) {
        if (count < 0) throw CoseException(CoseErrorReason(-count))
    }
}

private val CoseMLDSAAlgorithm.mobileAlgorithm: CoseSign1Algorithm
    get() =
        when (this) {
            CoseMLDSAAlgorithm.ML_DSA_44 -> CoseSign1Algorithm.ML_DSA_44
            CoseMLDSAAlgorithm.ML_DSA_65 -> CoseSign1Algorithm.ML_DSA_65
            CoseMLDSAAlgorithm.ML_DSA_87 -> CoseSign1Algorithm.ML_DSA_87
        }

internal object NativeBridge {
    private val loaded: Boolean by lazy {
        try {
            loadNativeLibrary() && abiVersionNative() == 5
        } catch (_: LinkageError) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    fun requireAvailable() {
        if (!loaded) throw CoseException(CoseErrorReason.PROVIDER_UNAVAILABLE)
    }

    external fun abiVersionNative(): Int

    external fun publicKeyRegistrationNative(input: ByteArray): Int

    external fun externalNative(phase: Int, algorithm: Int, flags: Int, packet: ByteArray, output: ByteArray): Int

    external fun signCapacityNative(algorithm: Int, payloadLength: Int): Int

    external fun createNative(
        algorithm: Int,
        content: ByteArray,
        aad: ByteArray,
        publicKey: ByteArray,
        kid: ByteArray,
        tagged: Boolean,
        signer: NativeSigner,
        output: ByteArray,
    ): Int

    external fun verifyNative(
        algorithm: Int,
        content: ByteArray,
        aad: ByteArray,
        publicKey: ByteArray,
        kid: ByteArray,
        requireUntagged: Boolean,
        requireLowS: Boolean,
        output: ByteArray,
    ): Int

    external fun deriveKidNative(algorithm: Int, publicKey: ByteArray, output: ByteArray): Int
}

internal class NativeSigner(private val signMessage: (ByteArray) -> ByteArray) {
    // Called synchronously and at most once by the Rust provider.
    fun sign(message: ByteArray, output: ByteArray): Int =
        try {
            val signature = signMessage(message)
            try {
                if (signature.size <= output.size) signature.copyInto(output)
                signature.size
            } finally {
                signature.fill(0)
            }
        } catch (error: CoseException) {
            when (error.reason) {
                CoseErrorReason.PROVIDER_UNAVAILABLE, CoseErrorReason.INVALID_SIGNATURE_ENCODING -> -error.reason.number
                else -> -CoseErrorReason.BACKEND_FAILURE.number
            }
        } finally {
            message.fill(0)
        }
}
