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
import java.security.spec.ECFieldFp
import java.security.spec.ECParameterSpec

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
                    KeyProperties.DIGEST_SHA256 !in info.digests || key.format != null ||
                    !isNistP256(publicKey.params)
                ) {
                    unavailable()
                }
                val point = x963(publicKey)
                try {
                    CoseSign1.deriveKeyId(point).fill(0)
                } catch (_: CoseException) {
                    point.fill(0)
                    unavailable()
                }
                AndroidKeystoreSigner(key, point)
            }
    }
}

private const val ANDROID_KEYSTORE = "AndroidKeyStore"
private const val P256_BITS = 256
private const val COORDINATE_BYTES = 32
private val P256_P = BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
private val P256_A = BigInteger("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc", 16)
private val P256_B = BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
private val P256_GX = BigInteger("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16)
private val P256_GY = BigInteger("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16)
private val P256_N = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)

private fun isNistP256(params: ECParameterSpec?): Boolean {
    if (params == null) return false
    val field = params.curve.field as? ECFieldFp ?: return false
    return field.p == P256_P &&
        params.curve.a == P256_A &&
        params.curve.b == P256_B &&
        params.generator.affineX == P256_GX &&
        params.generator.affineY == P256_GY &&
        params.order == P256_N &&
        params.cofactor == 1
}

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
