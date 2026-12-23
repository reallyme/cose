// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.cose

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.HexFormat
import kotlin.test.assertTrue
import kotlin.test.fail

internal fun main(args: Array<String>) {
    val bytes = HexFormat.of()
    val fixture =
        Files.readAllLines(Path.of(args[0])).filterNot { it.startsWith("#") }.associate { line ->
            val (name, encoded) = line.split('=', limit = 2)
            name to bytes.parseHex(encoded)
        }
    val key = fixture.getValue("public_key")
    val cose =
        bytes.parseHex("a5010203262001215820") + key.copyOfRange(1, 33) +
            bytes.parseHex("225820") + key.copyOfRange(33, 65)
    val inspected = CosePublicKey.inspect(cose)
    assertTrue(inspected.algorithm == CoseKeySignatureAlgorithm.ES256)
    assertTrue(inspected.signatureRegistration == 201)
    assertTrue(CoseKeySignatureAlgorithm.entries.none { it.number in setOf(0, 200, 210, 220, Int.MAX_VALUE) })
    val duplicate = cose.copyOf().also { it[0] = 0xa6.toByte() } + byteArrayOf(1, 2)
    for (invalid in listOf(duplicate, ByteArray(4097), byteArrayOf())) {
        assertTrue(runCatching { CosePublicKey.inspect(invalid) }.exceptionOrNull() is CoseException)
    }
    assertTrue(CoseSign1.deriveKeyId(key).contentEquals(fixture.getValue("derived_kid")))
    val payload = fixture.getValue("payload")
    val kid = fixture.getValue("kid")
    val envelope = fixture.getValue("envelope")
    val highS = fixture.getValue("high_s_envelope")
    val tagged = byteArrayOf(0xd2.toByte()) + envelope
    val signer =
        object : CoseES256Signer {
            override val publicKeyX963 = key

            override fun sign(message: ByteArray): ByteArray {
                assertTrue(message.contentEquals(fixture.getValue("sig_structure")))
                return fixture.getValue("high_s_signature_der").copyOf()
            }
        }
    assertTrue(CoseSign1.sign(payload, kid, signer).contentEquals(envelope))
    assertTrue(CosePreparedSign1::class.java.constructors.none { !it.isSynthetic })
    val enrolled = key.copyOf()
    val snapshot = CoseSign1.prepare(payload, kid, enrolled)
    enrolled.fill(0)
    snapshot.use { prepared ->
        prepared.bytesToSign.fill(0)
        assertTrue(prepared.bytesToSign.contentEquals(fixture.getValue("sig_structure")))
        assertTrue(prepared.finish(fixture.getValue("high_s_signature_der")).contentEquals(envelope))
    }
    snapshot.close()
    expect(CoseErrorReason.COMMON_INVALID_PARAMETER) { snapshot.bytesToSign }
    expect(CoseErrorReason.COMMON_INVALID_PARAMETER) { snapshot.finish(fixture.getValue("high_s_signature_der")) }
    expect(CoseErrorReason.SIGN1_INVALID_SIGNATURE) {
        CoseSign1.verify(fixture.getValue("tampered_envelope"), key, kid)
    }
    assertTrue(CoseSign1.verify(envelope, key, kid).contentEquals(payload))
    expect(CoseErrorReason.SIGN1_INVALID_SIGNATURE) { CoseSign1.verify(highS, key, kid) }
    expect(CoseErrorReason.COMMON_INVALID_FORMAT) { CoseSign1.verify(tagged, key, kid) }
    assertTrue(CoseSign1.verify(highS, key, kid, requireLowS = false).contentEquals(payload))
    assertTrue(CoseSign1.verify(tagged, key, kid, requireUntagged = false).contentEquals(payload))
    expect(CoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED) {
        CoseSign1.prepare(payload, kid, key, options = CoseSign1Options(x5chain = List(9) { ByteArray(1) }))
    }
    expect(CoseErrorReason.SIGN1_INVALID_SIGNATURE) { CoseSign1.verifyWithMetadata(highS, key, kid) }
    expect(CoseErrorReason.COMMON_INVALID_FORMAT) { CoseSign1.verifyWithMetadata(tagged, key, kid) }
    assertTrue(CoseSign1.verifyWithMetadata(envelope, key, kid).payload.contentEquals(payload))
    expect(CoseErrorReason.COMMON_INVALID_FORMAT) {
        val malformed = CoseSign1Type.MediaType("text/\uD800")
        CoseSign1.prepare(payload, kid, key, options = CoseSign1Options(type = malformed))
    }
    val invalidSigner =
        object : CoseES256Signer {
            override val publicKeyX963 = key

            override fun sign(message: ByteArray): ByteArray = byteArrayOf(0x30, 0)
        }
    expect(CoseErrorReason.SIGN1_INVALID_SIGNATURE_ENCODING) { CoseSign1.sign(payload, kid, invalidSigner) }

    val pair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val point = (pair.public as ECPublicKey).w
    val jcaSigner =
        object : CoseES256Signer {
            override val publicKeyX963 =
                byteArrayOf(4) + coordinate(point.affineX.toByteArray()) + coordinate(point.affineY.toByteArray())

            override fun sign(message: ByteArray): ByteArray =
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(pair.private)
                    update(message)
                    sign()
                }
        }
    // Generate fresh platform signatures across mixed payload and AAD lengths.
    repeat(200) { length ->
        val content = ByteArray(length) { it.toByte() }
        val aad = byteArrayOf(length.toByte())
        val signed = CoseSign1.sign(content, kid, jcaSigner, aad)
        assertTrue(CoseSign1.verify(signed, jcaSigner.publicKeyX963, kid, aad).contentEquals(content))
        expect(CoseErrorReason.SIGN1_INVALID_SIGNATURE) { CoseSign1.verify(signed, jcaSigner.publicKeyX963, kid) }
    }
    val type = CoseSign1Type.ContentFormat(61u)
    val chain = listOf(byteArrayOf(0x30, 0, 1), byteArrayOf(0x30, 0, 2))
    val detached =
        CoseSign1.sign(payload, kid, jcaSigner, CoseSign1Options(detached = true, type = type, x5chain = chain))
    val verified =
        CoseSign1
            .verifyWithMetadata(detached, jcaSigner.publicKeyX963, kid, detachedPayload = payload, expectedType = type)
    assertTrue(verified.payload == null && verified.type == type)
    assertTrue(
        verified.x5chain.size == chain.size &&
            verified.x5chain.zip(chain).all { (actual, expected) -> actual.contentEquals(expected) },
    )
    val secret = coordinate((pair.private as ECPrivateKey).s.toByteArray())
    try {
        val signed = CoseSign1.signWithCrypto(payload, kid, jcaSigner.publicKeyX963, secret)
        assertTrue(CoseSign1.verify(signed, jcaSigner.publicKeyX963, kid).contentEquals(payload))
        expect(CoseErrorReason.SIGN1_INVALID_SIGNATURE) { CoseSign1.signWithCrypto(payload, kid, key, secret) }
        expect(CoseErrorReason.COMMON_INVALID_PARAMETER) { CoseSign1.signWithCrypto(payload, kid, key, ByteArray(0)) }
    } finally {
        secret.fill(0)
    }
    withMLDSAVectors(Files.readString(Path.of(args[1])))
    println("COSE key-ID vectors, Crypto SDK signing, ML-DSA suites, and 200 JCA cases passed")
}

private fun withMLDSAVectors(fixture: String) {
    val hex = HexFormat.of()
    for ((number, algorithm, signatureBytes) in listOf(
        Triple(44, CoseMLDSAAlgorithm.ML_DSA_44, 2420),
        Triple(65, CoseMLDSAAlgorithm.ML_DSA_65, 3309),
        Triple(87, CoseMLDSAAlgorithm.ML_DSA_87, 4627),
    )) {
        fun field(name: String, suffix: String = "attached"): ByteArray {
            val record = fixture.substringAfter("\"cose-sign1-ml-dsa-$number-$suffix\"", "").substringBefore('}')
            val match = checkNotNull(Regex("\"$name\"\\s*:\\s*\"([0-9a-f]+)\"").find(record))
            return hex.parseHex(match.groupValues[1])
        }

        val key = field("public_key_hex")
        val kid = field("kid_hex")
        val payload = field("payload_hex")
        val envelope = field("cose_sign1_hex")
        assertTrue(CoseSign1.deriveMLDSAKeyId(algorithm, key).contentEquals(kid))
        assertTrue(CoseSign1.verifyMLDSA(envelope, key, kid, algorithm).contentEquals(payload))
        val signer =
            object : CoseMLDSASigner {
                override val publicKey = key

                override fun sign(message: ByteArray): ByteArray =
                    envelope.copyOfRange(envelope.size - signatureBytes, envelope.size)
            }
        assertTrue(CoseSign1.signMLDSA(payload, kid, algorithm, signer).contentEquals(envelope))
        val registration = CoseSign1Algorithm.valueOf(algorithm.name)
        val seed = field("private_key_seed_hex")
        try {
            val platformEnvelope = CoseSign1.signWithCrypto(payload, kid, key, seed, registration)
            assertTrue(CoseSign1.verifyMLDSA(platformEnvelope, key, kid, algorithm).contentEquals(payload))
        } finally {
            seed.fill(0)
        }
        val signature = envelope.copyOfRange(envelope.size - signatureBytes, envelope.size)
        val wrongSigner =
            object : CoseMLDSASigner {
                override val publicKey = key

                override fun sign(message: ByteArray): ByteArray =
                    field("cose_sign1_hex", "tampered-signature").takeLast(signatureBytes).toByteArray()
            }
        expect(CoseErrorReason.SIGN1_INVALID_SIGNATURE) { CoseSign1.signMLDSA(payload, kid, algorithm, wrongSigner) }
        CoseSign1.prepare(payload, kid, key, registration).use { prepared ->
            assertTrue(prepared.finish(signature).contentEquals(envelope))
            expect(CoseErrorReason.SIGN1_INVALID_SIGNATURE_ENCODING) {
                prepared.finish(signature.copyOf(signature.size - 1))
            }
            expect(CoseErrorReason.SIGN1_INVALID_SIGNATURE_ENCODING) { prepared.finish(signature + byteArrayOf(1)) }
        }
        for ((suffix, reason) in listOf(
            "tampered-signature" to CoseErrorReason.SIGN1_INVALID_SIGNATURE,
            "wrong-payload" to CoseErrorReason.SIGN1_INVALID_SIGNATURE,
            "truncated-signature" to CoseErrorReason.SIGN1_INVALID_SIGNATURE_ENCODING,
            "extended-signature" to CoseErrorReason.SIGN1_INVALID_SIGNATURE_ENCODING,
        )) {
            expect(reason) { CoseSign1.verifyMLDSA(field("cose_sign1_hex", suffix), key, kid, algorithm) }
        }
        expect(CoseErrorReason.SIGN1_INVALID_SIGNATURE) {
            CoseSign1.verifyMLDSA(envelope, key, kid, algorithm, externalAad = byteArrayOf(1))
        }
    }
}

private fun coordinate(bytes: ByteArray): ByteArray {
    val start = maxOf(0, bytes.size - 32)
    val result = ByteArray(32)
    bytes.copyInto(result, 32 - (bytes.size - start), start)
    return result
}

private fun expect(reason: CoseErrorReason, call: () -> Unit) {
    try {
        call()
        fail("Expected a typed COSE error")
    } catch (error: CoseException) {
        assertTrue(error.reason == reason && error.reasonNumber == reason.number)
    }
}
