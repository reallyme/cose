// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from reallyme/cose/v1/cose.proto. Do not edit.

package me.really.cose

internal const val COSE_NATIVE_ABI_VERSION: Int = 6

/** An RFC 9596 protected typ value. */
public sealed interface CoseSign1Type {
    public data class MediaType(public val value: String) : CoseSign1Type

    public data class ContentFormat(public val value: ULong) : CoseSign1Type
}

/** The protected certificate chain contains leaf-first DER. */
public class CoseSign1Options(
    public val detached: Boolean = false,
    public val tagged: Boolean = false,
    public val type: CoseSign1Type? = null,
    public val x5chain: List<ByteArray> = emptyList(),
)

/** Detached payloads are absent. An attached empty payload remains present. Trust is caller-owned. */
public class CoseVerifiedSign1 internal constructor(
    public val payload: ByteArray?,
    public val type: CoseSign1Type?,
    public val x5chain: List<ByteArray>,
)
