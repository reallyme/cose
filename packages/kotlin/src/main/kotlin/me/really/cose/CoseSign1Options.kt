// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.cose

import com.google.protobuf.ByteString
import com.google.protobuf.InvalidProtocolBufferException
import me.really.cose.internal.wire.Sign1Proto
import me.really.cose.internal.wire.Sign1Proto.CoseContentMode
import me.really.cose.internal.wire.Sign1Proto.CoseOperationRequest
import me.really.cose.internal.wire.Sign1Proto.CoseOperationResult
import me.really.cose.internal.wire.Sign1Proto.CoseX5ChainHeaderPlacement

private const val MESSAGE_LIMIT = 204_800
private const val CERTIFICATE_LIMIT = 8
private const val MEDIA_TYPE_LIMIT = 256

/**
 * Holds an immutable signing snapshot until closed. Use with Kotlin's `use` block.
 *
 * The protobuf-backed profile APIs (`prepare`, `finish`, `verifyWithMetadata`) copy
 * message fields through immutable protobuf `ByteString` instances on the JVM heap;
 * use the direct `sign`/`verify` overloads when callers require mutable `ByteArray`
 * wiping across the full call path.
 */
public class CosePreparedSign1 private constructor(
    private val prepared: ByteArray,
    private val publicKey: ByteArray,
    private val message: ByteArray,
) : AutoCloseable {
    private var closed = false

    public val bytesToSign: ByteArray
        @Synchronized get() {
            checkOpen()
            return message.copyOf()
        }

    /** Accepts DER for ES256 and the exact raw signature for pure ML-DSA. */
    @Synchronized
    @Throws(CoseException::class)
    public fun finish(signature: ByteArray): ByteArray {
        checkOpen()
        checkBudget(listOf(prepared, publicKey, signature))
        val snapshot =
            try {
                Sign1Proto.CoseSign1PrepareExternalRequest.parseFrom(prepared)
            } catch (_: InvalidProtocolBufferException) {
                throw CoseException(CoseErrorReason.BACKEND_INTERNAL)
            }
        val input =
            Sign1Proto.CoseSign1FinishExternalRequest
                .newBuilder()
                .setPrepared(snapshot)
                .setPublicKey(ByteString.copyFrom(publicKey))
                .setSignature(ByteString.copyFrom(signature))
        val result = externalSign1(CoseOperationRequest.newBuilder().setSign1FinishExternal(input).build())
        if (!result.hasSign1FinishExternal() || result.sign1FinishExternal.coseSign1.isEmpty) {
            throw CoseException(CoseErrorReason.BACKEND_INTERNAL)
        }
        return result.sign1FinishExternal.coseSign1.toByteArray()
    }

    @Synchronized
    override fun close() {
        if (closed) return
        prepared.fill(0)
        publicKey.fill(0)
        message.fill(0)
        closed = true
    }

    private fun checkOpen() {
        if (closed) throw CoseException(CoseErrorReason.COMMON_INVALID_PARAMETER)
    }

    // An internal constructor is public to Java. Only a successful preparation
    // may pair an encoded request with a signing message and an enrolled key.
    internal companion object {
        @JvmSynthetic
        internal fun prepare(
            builder: Sign1Proto.CoseSign1PrepareExternalRequest.Builder,
            algorithm: CoseSign1Algorithm,
            publicKey: ByteArray,
        ): CosePreparedSign1 {
            val enrolled = publicKey.copyOf()
            var transferred = false
            try {
                CoseSign1.deriveKeyId(algorithm, enrolled).fill(0)
                // Encode the same registration used to validate the enrolled key.
                val input = builder.setAlgorithmValue(algorithm.selector).build()
                val request = CoseOperationRequest.newBuilder().setSign1PrepareExternal(input).build()
                val result = externalSign1(request)
                if (!result.hasSign1PrepareExternal() || result.sign1PrepareExternal.signatureStructure.isEmpty) {
                    throw CoseException(CoseErrorReason.BACKEND_INTERNAL)
                }
                val snapshot =
                    CosePreparedSign1(
                        input.toByteArray(),
                        enrolled,
                        result.sign1PrepareExternal.signatureStructure.toByteArray(),
                    )
                transferred = true
                return snapshot
            } finally {
                if (!transferred) enrolled.fill(0)
            }
        }
    }
}

internal fun prepareSign1(
    payload: ByteArray,
    keyId: ByteArray,
    publicKey: ByteArray,
    algorithm: CoseSign1Algorithm,
    externalAad: ByteArray,
    options: CoseSign1Options,
): CosePreparedSign1 {
    val chain = options.x5chain.take(CERTIFICATE_LIMIT + 1)
    if (chain.size > CERTIFICATE_LIMIT) throw CoseException(CoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED)
    checkBudget(listOf(payload, keyId, publicKey, externalAad) + chain)
    val headers =
        Sign1Proto.CoseSign1Options
            .newBuilder()
            .setTag(options.tagged)
            .setX5ChainHeaderPlacement(CoseX5ChainHeaderPlacement.COSE_X5_CHAIN_HEADER_PLACEMENT_PROTECTED)
    if (chain.isNotEmpty()) {
        headers
            .setX5Chain(
                Sign1Proto.CoseX5Chain.newBuilder().addAllCertificatesDer(chain.map { ByteString.copyFrom(it) }),
            )
    }
    options.type?.let { headers.setProtectedType(it.toProto()) }
    val builder =
        Sign1Proto.CoseSign1PrepareExternalRequest
            .newBuilder()
            .setMode(
                if (options.detached) {
                    CoseContentMode.COSE_CONTENT_MODE_DETACHED
                } else {
                    CoseContentMode.COSE_CONTENT_MODE_ATTACHED
                },
            ).setPayload(ByteString.copyFrom(payload))
            .setKid(ByteString.copyFrom(keyId))
            .setExternalAad(ByteString.copyFrom(externalAad))
            .setOptions(headers)
    return CosePreparedSign1.prepare(builder, algorithm, publicKey)
}

internal fun verifySign1(
    encoded: ByteArray,
    publicKey: ByteArray,
    expectedKeyId: ByteArray,
    algorithm: CoseSign1Algorithm,
    detachedPayload: ByteArray?,
    externalAad: ByteArray,
    expectedType: CoseSign1Type?,
    requireUntagged: Boolean,
    requireLowS: Boolean,
): CoseVerifiedSign1 {
    checkBudget(listOfNotNull(encoded, publicKey, expectedKeyId, detachedPayload, externalAad))
    val input =
        Sign1Proto.CoseSign1VerifyRequest
            .newBuilder()
            .setCoseSign1(ByteString.copyFrom(encoded))
            .setExternalAad(ByteString.copyFrom(externalAad))
            .setPublicKey(ByteString.copyFrom(publicKey))
            .setExpectedKid(ByteString.copyFrom(expectedKeyId))
            .setRequireKid(true)
            .setPublicKeyAlgorithmValue(algorithm.selector)
            .addAllowedAlgorithmsValue(algorithm.selector)
    expectedType?.let { input.setExpectedType(it.toProto()) }
    val profile = Sign1Proto.CoseSign1VerifyProfileRequest.newBuilder().setRequest(input)
    if (detachedPayload != null) profile.setDetached(true).setDetachedPayload(ByteString.copyFrom(detachedPayload))
    val request = CoseOperationRequest.newBuilder().setSign1VerifyExternal(profile).build()
    val result = externalSign1(request, requireUntagged, requireLowS)
    val value = result.sign1VerifyExternal
    val placement =
        if (value.hasX5Chain()) {
            CoseX5ChainHeaderPlacement.COSE_X5_CHAIN_HEADER_PLACEMENT_PROTECTED
        } else {
            CoseX5ChainHeaderPlacement.COSE_X5_CHAIN_HEADER_PLACEMENT_UNSPECIFIED
        }
    if (!result.hasSign1VerifyExternal() || !value.hasVerified() ||
        value.verified.exactSignatureAlgorithmValue != algorithm.selector ||
        value.placement != placement || value.hasX5Chain() != (value.x5Chain.certificatesDerCount > 0)
    ) {
        throw CoseException(CoseErrorReason.BACKEND_INTERNAL)
    }
    val type = value.verified.protectedType
    val actualType =
        when {
            !value.verified.hasProtectedType() -> null
            type.hasMediaType() -> CoseSign1Type.MediaType(type.mediaType)
            type.hasContentFormat() -> CoseSign1Type.ContentFormat(type.contentFormat.toULong())
            else -> throw CoseException(CoseErrorReason.BACKEND_INTERNAL)
        }
    return CoseVerifiedSign1(
        if (detachedPayload == null) value.verified.payload.toByteArray() else null,
        actualType,
        value.x5Chain.certificatesDerList.map { it.toByteArray() },
    )
}

private fun checkBudget(fields: List<ByteArray>) {
    var remaining = MESSAGE_LIMIT
    for (field in fields) {
        if (field.size > remaining) throw CoseException(CoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED)
        remaining -= field.size
    }
}

private fun CoseSign1Type.toProto(): Sign1Proto.CoseType {
    val type = Sign1Proto.CoseType.newBuilder()
    when (this) {
        is CoseSign1Type.ContentFormat -> type.setContentFormat(value.toLong())
        is CoseSign1Type.MediaType -> {
            if (value.length > MEDIA_TYPE_LIMIT) throw CoseException(CoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED)
            // Protobuf replaces unpaired surrogates during serialization.
            // Never sign a different media type from the one supplied.
            if (!Charsets.UTF_8.newEncoder().canEncode(value)) {
                throw CoseException(CoseErrorReason.COMMON_INVALID_FORMAT)
            }
            val encoded = ByteString.copyFromUtf8(value)
            if (encoded.size() > MEDIA_TYPE_LIMIT) throw CoseException(CoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED)
            type.setMediaTypeBytes(encoded)
        }
    }
    return type.build()
}

private fun externalSign1(
    request: CoseOperationRequest,
    requireUntagged: Boolean = false,
    requireLowS: Boolean = false,
): CoseOperationResult {
    if (request.serializedSize > MESSAGE_LIMIT) throw CoseException(CoseErrorReason.COMMON_RESOURCE_LIMIT_EXCEEDED)
    NativeBridge.requireAvailable()
    val output = ByteArray(MESSAGE_LIMIT)
    val encoded = request.toByteArray()
    try {
        val count = NativeBridge.sign1ProtobufNative(requireUntagged, requireLowS, encoded, output)
        if (count < 0 && count != Int.MIN_VALUE) throw CoseException(CoseErrorReason(-count))
        if (count !in 1..output.size) throw CoseException(CoseErrorReason.BACKEND_INTERNAL)
        return CoseOperationResult.parser().parseFrom(output, 0, count)
    } catch (_: InvalidProtocolBufferException) {
        throw CoseException(CoseErrorReason.BACKEND_INTERNAL)
    } finally {
        encoded.fill(0)
        output.fill(0)
    }
}
