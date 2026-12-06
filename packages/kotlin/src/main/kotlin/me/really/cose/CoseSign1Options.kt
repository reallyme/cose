// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.cose

import java.nio.ByteBuffer

/** A protected RFC 9596 typ. */
public sealed interface CoseSign1Type {
    public data class MediaType(
        public val value: String,
    ) : CoseSign1Type

    public data class ContentFormat(
        public val value: ULong,
    ) : CoseSign1Type
}

/** The certificate chain is leaf-first DER and goes in the protected header. */
public class CoseSign1Options(
    public val detached: Boolean = false,
    public val tagged: Boolean = false,
    public val type: CoseSign1Type? = null,
    public val x5chain: List<ByteArray> = emptyList(),
)

public class CoseVerifiedSign1 internal constructor(
    /** Null denotes detached content. A zero-length array denotes an empty attached payload. */
    public val payload: ByteArray?,
    public val type: CoseSign1Type?,
    /** Signature-protected certificate bytes. Certificate trust belongs to the caller. */
    public val x5chain: List<ByteArray>,
)

/** Holds an immutable signing snapshot until closed. Use with Kotlin's use block. */
public class CosePreparedSign1 internal constructor(
    private val algorithm: CoseSign1Algorithm,
    private val flags: Int,
    private val packet: ByteArray,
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
        if (signature.size > PACKET_LIMIT - packet.size) throw CoseException(CoseErrorReason.RESOURCE_LIMIT)
        val input = packet.copyOf(packet.size + signature.size)
        try {
            val writer = ByteBuffer.wrap(input)
            writer.position(packet.size - Int.SIZE_BYTES)
            writer.putInt(signature.size).put(signature)
            return externalSign1(Sign1Phase.FINISH, algorithm, flags, input)
        } finally {
            input.fill(0)
        }
    }

    @Synchronized
    override fun close() {
        if (closed) return
        packet.fill(0)
        message.fill(0)
        closed = true
    }

    private fun checkOpen() {
        if (closed) throw CoseException(CoseErrorReason.COMMON_INVALID_PARAMETER)
    }
}

internal enum class Sign1Phase(
    val selector: Int,
) {
    PREPARE(0),
    FINISH(1),
    VERIFY(2),
}

private const val PACKET_LIMIT = 3 * 65_536 + 8192
private const val HAS_TYPE = 64
private const val NUMERIC_TYPE = 32

internal fun externalSign1(
    phase: Sign1Phase,
    algorithm: CoseSign1Algorithm,
    flags: Int,
    packet: ByteArray,
): ByteArray {
    NativeBridge.requireAvailable()
    val output = ByteArray(minOf(PACKET_LIMIT, packet.size + 8192))
    try {
        val size = NativeBridge.externalNative(phase.selector, algorithm.selector, flags, packet, output)
        if (size < 0) throw CoseException(CoseErrorReason(-size))
        if (size > output.size) throw CoseException(CoseErrorReason.BACKEND_FAILURE)
        return output.copyOf(size)
    } finally {
        output.fill(0)
    }
}

internal fun encodeSign1Fields(fields: List<ByteArray>): ByteArray {
    var size = 0
    for (field in fields) {
        if (field.size > PACKET_LIMIT - size - Int.SIZE_BYTES) throw CoseException(CoseErrorReason.RESOURCE_LIMIT)
        size += Int.SIZE_BYTES + field.size
    }
    val output = ByteBuffer.allocate(size)
    for (field in fields) output.putInt(field.size).put(field)
    return output.array()
}

internal fun CoseSign1Type?.encodeSign1Type(): Pair<Int, ByteArray> =
    when (this) {
        is CoseSign1Type.MediaType -> HAS_TYPE to value.encodeToByteArray()
        is CoseSign1Type.ContentFormat -> (HAS_TYPE or NUMERIC_TYPE) to ByteBuffer.allocate(Long.SIZE_BYTES).putLong(value.toLong()).array()
        null -> 0 to ByteArray(0)
    }

internal fun decodeSign1Result(
    encoded: ByteArray,
    detached: Boolean,
): CoseVerifiedSign1 {
    val source = ByteBuffer.wrap(encoded)
    if (!source.hasRemaining()) throw CoseException(CoseErrorReason.BACKEND_FAILURE)
    val placement = source.get().toInt()
    if (placement !in 0..1) throw CoseException(CoseErrorReason.BACKEND_FAILURE)
    val payload = source.readSign1Field()
    if (!source.hasRemaining()) throw CoseException(CoseErrorReason.BACKEND_FAILURE)
    val type =
        when (source.get().toInt()) {
            0 -> {
                null
            }

            1 -> {
                CoseSign1Type.MediaType(source.readSign1Field().decodeToString())
            }

            2 -> {
                val value = source.readSign1Field()
                if (value.size != Long.SIZE_BYTES) throw CoseException(CoseErrorReason.BACKEND_FAILURE)
                CoseSign1Type.ContentFormat(ByteBuffer.wrap(value).long.toULong())
            }

            else -> {
                throw CoseException(CoseErrorReason.BACKEND_FAILURE)
            }
        }
    val chain =
        buildList {
            while (source.hasRemaining()) add(source.readSign1Field())
        }
    if ((placement == 0) != chain.isEmpty()) throw CoseException(CoseErrorReason.BACKEND_FAILURE)
    return CoseVerifiedSign1(if (detached) null else payload, type, chain)
}

private fun ByteBuffer.readSign1Field(): ByteArray {
    if (remaining() < Int.SIZE_BYTES) throw CoseException(CoseErrorReason.BACKEND_FAILURE)
    val count = int
    if (count < 0 || count > remaining()) throw CoseException(CoseErrorReason.BACKEND_FAILURE)
    return ByteArray(count).also { get(it) }
}
