// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.cose

/** A verified public COSE_Key algorithm registration from the protobuf contract. */
public class CosePublicKey private constructor(public val algorithm: CoseKeySignatureAlgorithm) {
    public val signatureRegistration: Int get() = algorithm.number

    public companion object {
        private const val MAX_ENCODED_KEY = 4096

        /** No private parameters are accepted. The caller retains ownership of the encoded key. */
        @JvmStatic
        @Throws(CoseException::class)
        public fun inspect(encoded: ByteArray): CosePublicKey {
            if (encoded.size > MAX_ENCODED_KEY) throw CoseException(CoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED)
            NativeBridge.requireAvailable()
            val result = NativeBridge.publicKeyRegistrationNative(encoded)
            if (result == 0 || result == Int.MIN_VALUE) throw CoseException(CoseErrorReason.BACKEND_INTERNAL)
            if (result < 0) throw CoseException(CoseErrorReason(-result))
            val algorithm =
                CoseKeySignatureAlgorithm.entries.firstOrNull { it.number == result }
                    ?: throw CoseException(CoseErrorReason.BACKEND_INTERNAL)
            return CosePublicKey(algorithm)
        }
    }
}
