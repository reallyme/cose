// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.cose.consumer

import android.app.Activity
import android.app.Instrumentation
import android.os.Build
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import me.really.cose.AndroidCryptoSigner
import me.really.cose.AndroidKeystoreSigner
import me.really.cose.CoseES256Signer
import me.really.cose.CoseErrorReason
import me.really.cose.CoseException
import me.really.cose.CoseMLDSAAlgorithm
import me.really.cose.CoseMLDSASigner
import me.really.cose.CosePublicKey
import me.really.cose.CoseSign1
import me.really.cose.CoseSign1Algorithm
import org.json.JSONObject
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.UUID

class ConsumerTest : Instrumentation() {
    private var protection: AndroidKeystoreSigner.Protection? = null

    override fun onCreate(arguments: Bundle) {
        protection = arguments.getString("protection")?.let(AndroidKeystoreSigner.Protection::valueOf)
        start()
    }

    override fun onStart() {
        try {
            runFixture()
            runMLDSAVectors()
            runCryptoSdkSigning()
            protection?.let(::runHardware)
            finish(Activity.RESULT_OK, Bundle().apply { putString("cose", "PASS") })
        } catch (error: Exception) {
            finish(Activity.RESULT_CANCELED, Bundle().apply { putString("cose", error.javaClass.simpleName) })
        }
    }

    private fun runCryptoSdkSigning() {
        val pair =
            KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val point = (pair.public as ECPublicKey).w

        fun coordinate(value: BigInteger): ByteArray {
            val input = value.toByteArray()
            val size = minOf(input.size, 32)
            return ByteArray(32).also { input.copyInto(it, 32 - size, input.size - size) }
        }
        val publicKey = byteArrayOf(4) + coordinate(point.affineX) + coordinate(point.affineY)
        val secret = coordinate((pair.private as ECPrivateKey).s)
        val payload = byteArrayOf(1, 2, 3)
        val kid = CoseSign1.deriveKeyId(publicKey)
        try {
            val envelope = CoseSign1.signWithCrypto(payload, kid, publicKey, secret)
            check(CoseSign1.verify(envelope, publicKey, kid).contentEquals(payload))
        } finally {
            secret.fill(0)
        }
        expectRejection(CoseErrorReason.COMMON_INVALID_PARAMETER) {
            AndroidCryptoSigner.fromHandle(ByteArray(0), publicKey)
        }
        expectRejection(CoseErrorReason.PROVIDER_UNAVAILABLE) {
            AndroidCryptoSigner.fromHandle(byteArrayOf(1), publicKey)
        }
    }

    private fun runFixture() {
        val fixture =
            targetContext.assets.open("mobile-es256.txt").bufferedReader().useLines { lines ->
                lines.filter { '=' in it }.associate { line ->
                    line.substringBefore('=') to
                        line
                            .substringAfter('=')
                            .chunked(2)
                            .map { byte -> byte.toInt(16).toByte() }
                            .toByteArray()
                }
            }
        val key = fixture.getValue("public_key")
        val cose =
            byteArrayOf(-91, 1, 2, 3, 38, 32, 1, 33, 88, 32) + key.copyOfRange(1, 33) +
                byteArrayOf(34, 88, 32) + key.copyOfRange(33, 65)
        check(CosePublicKey.inspect(cose).signatureRegistration == 201)
        expectRejection(CoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED) { CosePublicKey.inspect(ByteArray(4097)) }
        val payload = fixture.getValue("payload")
        val kid = fixture.getValue("kid")
        var calls = 0
        val signer =
            object : CoseES256Signer {
                override val publicKeyX963: ByteArray get() = fixture.getValue("public_key")

                override fun sign(message: ByteArray): ByteArray {
                    check(message.contentEquals(fixture.getValue("sig_structure")))
                    calls += 1
                    return fixture.getValue("signature_der").copyOf()
                }
            }
        val encoded = CoseSign1.sign(payload, kid, signer)
        check(CoseSign1.deriveKeyId(signer.publicKeyX963).contentEquals(fixture.getValue("derived_kid")))
        check(encoded.contentEquals(fixture.getValue("envelope")))
        check(CoseSign1.verify(encoded, signer.publicKeyX963, kid).contentEquals(payload))
        CoseSign1.prepare(payload, kid, signer.publicKeyX963).use { prepared ->
            check(prepared.bytesToSign.contentEquals(fixture.getValue("sig_structure")))
            check(prepared.finish(fixture.getValue("signature_der")).contentEquals(encoded))
        }
        expectRejection(CoseErrorReason.SIGN1_INVALID_SIGNATURE) {
            CoseSign1.verify(fixture.getValue("tampered_envelope"), signer.publicKeyX963, kid)
        }
        val tagged = CoseSign1.sign(payload, kid, signer, tagged = true)
        check(tagged.contentEquals(byteArrayOf(0xd2.toByte()) + encoded))
        expectRejection(CoseErrorReason.COMMON_INVALID_FORMAT) { CoseSign1.verify(tagged, signer.publicKeyX963, kid) }
        check(CoseSign1.verify(tagged, signer.publicKeyX963, kid, requireUntagged = false).contentEquals(payload))
        val highS = fixture.getValue("high_s_envelope")
        expectRejection(CoseErrorReason.SIGN1_INVALID_SIGNATURE) { CoseSign1.verify(highS, signer.publicKeyX963, kid) }
        check(CoseSign1.verify(highS, signer.publicKeyX963, kid, requireLowS = false).contentEquals(payload))
        expectRejection(CoseErrorReason(400)) { CoseSign1.verify(encoded, signer.publicKeyX963, byteArrayOf(9)) }
        expectRejection(CoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED) {
            CoseSign1.sign(ByteArray(65_537), kid, signer)
        }
        expectRejection(CoseErrorReason.PROVIDER_UNAVAILABLE) {
            AndroidKeystoreSigner.load("missing-${UUID.randomUUID()}", AndroidKeystoreSigner.Protection.STRONGBOX)
        }
        expectRejection(CoseErrorReason.SIGN1_INVALID_SIGNATURE_ENCODING) {
            val invalid =
                object : CoseES256Signer {
                    override val publicKeyX963: ByteArray get() = signer.publicKeyX963

                    override fun sign(message: ByteArray): ByteArray =
                        throw CoseException(CoseErrorReason.SIGN1_INVALID_SIGNATURE_ENCODING)
                }
            CoseSign1.sign(payload, kid, invalid)
        }
        rejectAliasedBuffers(encoded, signer.publicKeyX963, kid)
        check(encoded.contentEquals(fixture.getValue("envelope")))
        check(calls == 2)
    }

    private fun rejectAliasedBuffers(encoded: ByteArray, key: ByteArray, kid: ByteArray) {
        // Exercise the raw JNI contract without widening the published Kotlin API.
        val bridge = Class.forName("me.really.cose.NativeBridge")
        val bytes = ByteArray::class.java
        val flag = checkNotNull(Boolean::class.javaPrimitiveType)
        val selector = checkNotNull(Int::class.javaPrimitiveType)
        val verify = bridge.getMethod("verifyNative", selector, bytes, bytes, bytes, bytes, flag, flag, bytes)
        val instance = bridge.getField("INSTANCE").get(null)
        check(verify.invoke(instance, 201, encoded, ByteArray(0), key, kid, true, true, encoded) == -130)
    }

    private fun runMLDSAVectors() {
        val source =
            targetContext.assets
                .open("cose-sign1-pq.json")
                .bufferedReader()
                .use { it.readText() }
        val cases = JSONObject(source).getJSONArray("cases")
        for ((number, algorithm, signatureBytes) in listOf(
            Triple(44, CoseMLDSAAlgorithm.ML_DSA_44, 2420),
            Triple(65, CoseMLDSAAlgorithm.ML_DSA_65, 3309),
            Triple(87, CoseMLDSAAlgorithm.ML_DSA_87, 4627),
        )) {
            val record =
                (0 until cases.length())
                    .asSequence()
                    .map(cases::getJSONObject)
                    .single { it.getString("id") == "cose-sign1-ml-dsa-$number-attached" }

            fun field(name: String): ByteArray =
                record
                    .getString(name)
                    .chunked(2)
                    .map { it.toInt(16).toByte() }
                    .toByteArray()
            val key = field("public_key_hex")
            val kid = field("kid_hex")
            val payload = field("payload_hex")
            val envelope = field("cose_sign1_hex")
            val registration = CoseSign1Algorithm.valueOf(algorithm.name)
            check(CoseSign1.deriveMLDSAKeyId(algorithm, key).contentEquals(kid))
            check(CoseSign1.verifyMLDSA(envelope, key, kid, algorithm).contentEquals(payload))
            val seed = field("private_key_seed_hex")
            try {
                val platformEnvelope = CoseSign1.signWithCrypto(payload, kid, key, seed, registration)
                check(CoseSign1.verifyMLDSA(platformEnvelope, key, kid, algorithm).contentEquals(payload))
            } finally {
                seed.fill(0)
            }
            val signer =
                object : CoseMLDSASigner {
                    override val publicKey = key

                    override fun sign(message: ByteArray): ByteArray =
                        envelope.copyOfRange(envelope.size - signatureBytes, envelope.size)
                }
            check(CoseSign1.signMLDSA(payload, kid, algorithm, signer).contentEquals(envelope))
            CoseSign1.prepare(payload, kid, key, registration).use { prepared ->
                val signature = envelope.copyOfRange(envelope.size - signatureBytes, envelope.size)
                check(prepared.finish(signature).contentEquals(envelope))
                expectRejection(CoseErrorReason.SIGN1_INVALID_SIGNATURE_ENCODING) {
                    prepared.finish(signature + byteArrayOf(1))
                }
            }
        }
    }

    private fun runHardware(protection: AndroidKeystoreSigner.Protection) {
        // The signer must attest the requested hardware security level before use.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            throw CoseException(CoseErrorReason.PROVIDER_UNAVAILABLE)
        }
        val alias = "reallyme-cose-instrumentation-${UUID.randomUUID()}"
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
                initialize(
                    KeyGenParameterSpec
                        .Builder(alias, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .setIsStrongBoxBacked(protection == AndroidKeystoreSigner.Protection.STRONGBOX)
                        .build(),
                )
                generateKeyPair()
            }
            val signer = AndroidKeystoreSigner.load(alias, protection)
            val payload = byteArrayOf(1, 2, 3)
            val kid = byteArrayOf(4)
            val aad = byteArrayOf(5)
            val envelope = CoseSign1.sign(payload, kid, signer, externalAad = aad)
            check(CoseSign1.verify(envelope, signer.publicKeyX963, kid, aad).contentEquals(payload))
            val verifier = Signature.getInstance("SHA256withECDSA")
            val publicKey = store.getCertificate(alias).publicKey
            val halfOrder = BigInteger("7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8", 16)
            repeat(32) { nonce ->
                val message = payload + nonce.toByte()
                val der = signer.sign(message)
                val sTag = 4 + der[3].toUByte().toInt()
                check(der[sTag] == 2.toByte())
                check(BigInteger(1, der.copyOfRange(sTag + 2, der.size)) <= halfOrder)
                verifier.initVerify(publicKey)
                verifier.update(message)
                check(verifier.verify(der))
            }
        } finally {
            store.deleteEntry(alias)
        }
    }

    private fun expectRejection(reason: CoseErrorReason, operation: () -> Unit) {
        try {
            operation()
            error("Expected rejection")
        } catch (error: CoseException) {
            check(error.reason == reason)
        }
    }
}
