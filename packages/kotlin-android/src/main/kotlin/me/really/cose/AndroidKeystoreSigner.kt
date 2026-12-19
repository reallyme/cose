// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.cose

import android.os.Build
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import me.really.crypto.ReallyMeCryptoException
import me.really.crypto.ReallyMeP256Ecdsa
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.interfaces.ECPublicKey

/** A signing capability for an existing key. The app owns enrollment and deletion. */
public class AndroidKeystoreSigner private constructor(
    private val privateKey: PrivateKey,
    private val publicPoint: ByteArray,
) : CoseES256Signer {
    public enum class Protection {
        STRONGBOX,
        TRUSTED_EXECUTION_ENVIRONMENT,
    }

    public override val publicKeyX963: ByteArray get() = publicPoint.copyOf()

    public override fun sign(message: ByteArray): ByteArray =
        keystore {
            // Provider selection happens against the Keystore PrivateKey at initSign.
            val signature =
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(privateKey)
                    update(message)
                    sign()
                }
            try {
                ReallyMeP256Ecdsa.normalizeDerSignatureLowS(signature)
            } catch (_: ReallyMeCryptoException) {
                throw CoseException(CoseErrorReason.SIGN1_INVALID_SIGNATURE_ENCODING)
            } finally {
                signature.fill(0)
            }
        }

    public companion object {
        @Throws(CoseException::class)
        public fun load(alias: String, protection: Protection): AndroidKeystoreSigner =
            keystore {
                // Earlier versions cannot attest the requested hardware protection level.
                // Never substitute a weaker test for an explicit StrongBox or TEE request.
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) unavailable()
                val store = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                val entry = store.getEntry(alias, null) as? KeyStore.PrivateKeyEntry ?: unavailable()
                val publicKey = entry.certificate.publicKey as? ECPublicKey ?: unavailable()
                val key = entry.privateKey
                val info =
                    KeyFactory
                        .getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
                        .getKeySpec(key, KeyInfo::class.java)
                val expectedLevel =
                    when (protection) {
                        Protection.STRONGBOX -> KeyProperties.SECURITY_LEVEL_STRONGBOX
                        Protection.TRUSTED_EXECUTION_ENVIRONMENT -> KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
                    }
                if (info.securityLevel != expectedLevel || info.origin != KeyProperties.ORIGIN_GENERATED ||
                    info.keySize != P256_BITS || (info.purposes and KeyProperties.PURPOSE_SIGN) == 0 ||
                    KeyProperties.DIGEST_SHA256 !in info.digests || key.format != null
                ) {
                    unavailable()
                }
                AndroidKeystoreSigner(key, x963(publicKey))
            }
    }
}

private const val ANDROID_KEYSTORE = "AndroidKeyStore"
private const val P256_BITS = 256
private const val COORDINATE_BYTES = 32

private fun x963(key: ECPublicKey): ByteArray {
    val x = coordinate(key.w.affineX)
    val y = coordinate(key.w.affineY)
    val encoded = ByteArray(1 + COORDINATE_BYTES + COORDINATE_BYTES)
    encoded[0] = 4
    x.copyInto(encoded, 1)
    y.copyInto(encoded, 1 + COORDINATE_BYTES)
    return encoded
}

private fun coordinate(value: BigInteger): ByteArray {
    if (value.signum() < 0 || value.bitLength() > P256_BITS) unavailable()
    val bytes = value.toByteArray()
    val start = if (bytes.size > COORDINATE_BYTES) 1 else 0
    val coordinate = ByteArray(COORDINATE_BYTES)
    bytes.copyInto(coordinate, COORDINATE_BYTES - (bytes.size - start), start)
    return coordinate
}

private fun unavailable(): Nothing = throw CoseException(CoseErrorReason.PROVIDER_UNAVAILABLE)

private inline fun <T> keystore(operation: () -> T): T =
    try {
        operation()
    } catch (error: CoseException) {
        throw error
    } catch (_: GeneralSecurityException) {
        unavailable()
    } catch (_: ProviderException) {
        unavailable()
    } catch (_: SecurityException) {
        unavailable()
    } catch (_: java.io.IOException) {
        unavailable()
    }
