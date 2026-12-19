// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from reallyme/cose/v1/cose.proto. Do not edit.

import Foundation

let coseNativeABIVersion: Int32 = 6

/// An RFC 9596 protected typ value.
public enum CoseSign1Type: Equatable, Sendable {
    case mediaType(String)
    case contentFormat(UInt64)
}

/// The protected certificate chain contains leaf-first DER.
public struct CoseSign1Options: Sendable {
    public let detached: Bool
    public let tagged: Bool
    public let type: CoseSign1Type?
    public let x5chain: [Data]

    public init(
        detached: Bool = false,
        tagged: Bool = false,
        type: CoseSign1Type? = nil,
        x5chain: [Data] = []
    ) {
        self.detached = detached
        self.tagged = tagged
        self.type = type
        self.x5chain = x5chain
    }
}

/// Detached payloads are absent. An attached empty payload remains present. Trust is caller-owned.
public struct CoseVerifiedSign1: Sendable {
    public let payload: Data?
    public let type: CoseSign1Type?
    public let x5chain: [Data]
}
