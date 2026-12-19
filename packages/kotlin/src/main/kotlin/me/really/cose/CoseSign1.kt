// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.cose

import me.really.crypto.ReallyMeCrypto
import me.really.crypto.ReallyMeCryptoException
import me.really.crypto.ReallyMeRustNativeProvider
import me.really.crypto.ReallyMeSignatureAlgorithm

internal object Sign1Operations {
    private const val MAX_ENVELOPE_BYTES = 65_536
    private const val KEY_ID_BYTES = 32
    private const val SIGNING_SECRET_BYTES = 32

    @JvmSynthetic
    internal fun signWithCrypto(
        payload: ByteArray,
        keyId: ByteArray,
        publicKey: ByteArray,
        secretKey: ByteArray,
        algorithm: CoseSign1Algorithm,
        externalAad: ByteArray,
        options: CoseSign1Options,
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
        return prepareSign1(payload, keyId, publicKey, algorithm, externalAad, options).use { prepared ->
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
                    } catch (_: LinkageError) {
                        throw CoseException(CoseErrorReason.PROVIDER_UNAVAILABLE)
                    } catch (_: SecurityException) {
                        throw CoseException(CoseErrorReason.PROVIDER_UNAVAILABLE)
                    }
                }
            } finally {
                key.fill(0)
            }
        }
    }

    @JvmSynthetic
    internal fun complete(prepared: CosePreparedSign1, sign: (ByteArray) -> ByteArray): ByteArray {
        val message = prepared.bytesToSign
        try {
            val signature =
                try {
                    sign(message)
                } catch (error: CoseException) {
                    throw error
                } catch (_: RuntimeException) {
                    throw CoseException(CoseErrorReason.BACKEND_INTERNAL)
                }
            try {
                return prepared.finish(signature)
            } finally {
                signature.fill(0)
            }
        } finally {
            message.fill(0)
        }
    }

    @JvmSynthetic
    internal fun deriveKeyId(algorithm: CoseSign1Algorithm, publicKey: ByteArray): ByteArray {
        NativeBridge.requireAvailable()
        return output(KEY_ID_BYTES) { NativeBridge.deriveKidNative(algorithm.selector, publicKey, it) }
    }

    @JvmSynthetic
    internal fun create(
        algorithm: CoseSign1Algorithm,
        payload: ByteArray,
        keyId: ByteArray,
        publicKey: ByteArray,
        externalAad: ByteArray,
        tagged: Boolean,
        sign: (ByteArray) -> ByteArray,
    ): ByteArray {
        NativeBridge.requireAvailable()
        val capacity = NativeBridge.signCapacityNative(algorithm.selector, payload.size)
        checkReceipt(capacity)
        return output(capacity) {
            NativeBridge
                .createNative(
                    algorithm.selector,
                    payload,
                    externalAad,
                    publicKey,
                    keyId,
                    tagged,
                    NativeSigner(sign),
                    it,
                )
        }
    }

    @JvmSynthetic
    internal fun verify(
        algorithm: CoseSign1Algorithm,
        encoded: ByteArray,
        publicKey: ByteArray,
        expectedKeyId: ByteArray,
        externalAad: ByteArray,
        requireUntagged: Boolean,
        requireLowS: Boolean,
    ): ByteArray {
        if (encoded.size > MAX_ENVELOPE_BYTES) throw CoseException(CoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED)
        NativeBridge.requireAvailable()
        return output(encoded.size) {
            NativeBridge
                .verifyNative(
                    algorithm.selector,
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
            if (count > capacity) throw CoseException(CoseErrorReason.BACKEND_INTERNAL)
            return output.copyOf(count)
        } finally {
            output.fill(0)
        }
    }

    private fun checkReceipt(count: Int) {
        if (count == Int.MIN_VALUE) throw CoseException(CoseErrorReason.BACKEND_INTERNAL)
        if (count < 0) throw CoseException(CoseErrorReason(-count))
    }
}

internal object NativeBridge {
    private val loaded: Boolean by lazy {
        try {
            loadNativeLibrary() && abiVersionNative() == COSE_NATIVE_ABI_VERSION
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

    external fun sign1ProtobufNative(
        requireUntagged: Boolean,
        requireLowS: Boolean,
        request: ByteArray,
        output: ByteArray,
    ): Int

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
                CoseErrorReason.PROVIDER_UNAVAILABLE,
                CoseErrorReason.SIGN1_INVALID_SIGNATURE_ENCODING,
                -> -error.reason.number
                else -> -CoseErrorReason.BACKEND_INTERNAL.number
            }
        } finally {
            message.fill(0)
        }
}
