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

/// Canonical protobuf registration of an inspected key. Signing support is a separate capability.
public enum CoseKeySignatureAlgorithm: Int32, Sendable {
    case ed25519 = 100
    case es256 = 201
    case es384 = 212
    case es512 = 222
    case edDsa = 101
    case esp256 = 202
    case esp384 = 211
    case esp512 = 221
    case es256K = 230
    case mlDsa44 = 1000
    case mlDsa65 = 1010
    case mlDsa87 = 1020
    case ps256 = 300
    case ps384 = 301
    case ps512 = 302
    case rs256 = 310
    case rs384 = 311
    case rs512 = 312
}

/// Sign the full message with P-256 and SHA-256 and return ASN.1 DER.
public protocol CoseES256Signer: Sendable {
    var publicKeyX963: Data { get }
    func sign(message: Data) throws(CoseErrorReason) -> Data
}

/// Sign the full message with pure ML-DSA and an empty context and return the raw signature.
public protocol CoseMLDSASigner: Sendable {
    var publicKey: Data { get }
    func sign(message: Data) throws(CoseErrorReason) -> Data
}
