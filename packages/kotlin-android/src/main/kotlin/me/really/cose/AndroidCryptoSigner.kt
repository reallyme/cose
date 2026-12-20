// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.cose

import me.really.crypto.ReallyMeAndroidKeyLimits
import me.really.crypto.ReallyMeAndroidPlatformKeys
import me.really.crypto.ReallyMeCryptoException

/** Adopts a Crypto SDK Android Keystore handle without exporting the key. */
public class AndroidCryptoSigner private constructor(
    private val handle: ByteArray,
    private val boundPublicKey: ByteArray,
) : CoseES256Signer,
    AutoCloseable {
    private var closed = false

    public override val publicKeyX963: ByteArray
        @Synchronized get() {
            checkOpen()
            return boundPublicKey.copyOf()
        }

    @Synchronized
    public override fun sign(message: ByteArray): ByteArray {
        checkOpen()
        return try {
            ReallyMeAndroidPlatformKeys.sign(message, handle)
        } catch (_: ReallyMeCryptoException) {
            throw CoseException(CoseErrorReason.PROVIDER_UNAVAILABLE)
        }
    }

    /** Wipes the local handle. Only the Crypto SDK can delete the enrolled key. */
    @Synchronized
    override fun close() {
        closed = true
        handle.fill(0)
        boundPublicKey.fill(0)
    }

    private fun checkOpen() {
        if (closed) throw CoseException(CoseErrorReason.PROVIDER_UNAVAILABLE)
    }

    public companion object {
        private const val HANDLE_LIMIT = 1024
        private const val P256_X963_BYTES = 65
        private const val COMPRESSED_POINT_EVEN_Y = 2

        /** Binds the enrolled uncompressed point to the Crypto SDK's signing handle. */
        @JvmStatic
        @Throws(CoseException::class)
        public fun fromHandle(privateKeyHandle: ByteArray, publicKeyX963: ByteArray): AndroidCryptoSigner {
            if (privateKeyHandle.isEmpty() || privateKeyHandle.size > HANDLE_LIMIT) {
                throw CoseException(CoseErrorReason.COMMON_INVALID_PARAMETER)
            }
            if (publicKeyX963.size != P256_X963_BYTES) throw CoseException(CoseErrorReason.KEY_INVALID_LENGTH)
            val point = publicKeyX963.copyOf()
            val handle = privateKeyHandle.copyOf()
            var transferred = false
            try {
                // Validate both coordinates before comparing the compressed form
                // returned by Crypto's handle API.
                CoseSign1.deriveKeyId(point).fill(0)
                val expected =
                    point.copyOf(ReallyMeAndroidKeyLimits.COMPRESSED_PUBLIC_KEY_LENGTH).apply {
                        this[0] = (COMPRESSED_POINT_EVEN_Y or (point.last().toInt() and 1)).toByte()
                    }
                val publicKey = ReallyMeAndroidPlatformKeys.getPublicKey(handle)
                if (!publicKey.contentEquals(expected)) throw CoseException(CoseErrorReason.KEY_ALGORITHM_MISMATCH)
                val signer = AndroidCryptoSigner(handle, point)
                transferred = true
                return signer
            } catch (_: ReallyMeCryptoException) {
                throw CoseException(CoseErrorReason.PROVIDER_UNAVAILABLE)
            } finally {
                if (!transferred) {
                    handle.fill(0)
                    point.fill(0)
                }
            }
        }
    }
}
