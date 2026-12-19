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

public enum CoseSign1 {
    /// Sign attached content with the enrolled ES256 key.
    public static func sign(
        payload: Data, externalAAD: Data = Data(), keyID: Data,
        tagged: Bool = false, using signer: any CoseES256Signer
    ) throws(CoseErrorReason) -> Data {
        try create(CoseSign1Algorithm.es256, payload, externalAAD, signer.publicKeyX963, keyID, tagged, signer.sign)
    }

    /// Sign attached or detached content with the enrolled ES256 key.
    public static func sign(
        payload: Data, externalAAD: Data = Data(), keyID: Data,
        options: CoseSign1Options, using signer: any CoseES256Signer
    ) throws(CoseErrorReason) -> Data {
        let prepared = try prepare(
            payload: payload, externalAAD: externalAAD, publicKey: signer.publicKeyX963,
            keyID: keyID, algorithm: CoseSign1Algorithm.es256, options: options)
        return try prepared.complete(signer.sign)
    }

    /// Authenticate attached ES256 content against the trusted key and expected key ID.
    public static func verify(
        _ encoded: Data, externalAAD: Data = Data(), publicKeyX963: Data, expectedKeyID: Data,
        requireUntagged: Bool = true, requireLowS: Bool = true
    ) throws(CoseErrorReason) -> Data {
        try verify(
            CoseSign1Algorithm.es256, encoded, externalAAD, publicKeyX963, expectedKeyID,
            requireUntagged, requireLowS)
    }

    /// Derive the SHA-256 identifier of the canonical ES256 COSE_Key.
    public static func deriveKeyID(
        publicKeyX963: Data
    ) throws(CoseErrorReason) -> Data {
        try deriveKeyID(algorithm: CoseSign1Algorithm.es256, publicKey: publicKeyX963)
    }

    /// Sign attached content with the enrolled ML-DSA key.
    public static func signMLDSA(
        payload: Data, externalAAD: Data = Data(), keyID: Data, algorithm: CoseMLDSAAlgorithm,
        tagged: Bool = false, using signer: any CoseMLDSASigner
    ) throws(CoseErrorReason) -> Data {
        try create(algorithm.mobileAlgorithm, payload, externalAAD, signer.publicKey, keyID, tagged, signer.sign)
    }

    /// Sign attached or detached content with the enrolled ML-DSA key.
    public static func signMLDSA(
        payload: Data, externalAAD: Data = Data(), keyID: Data, algorithm: CoseMLDSAAlgorithm,
        options: CoseSign1Options, using signer: any CoseMLDSASigner
    ) throws(CoseErrorReason) -> Data {
        let prepared = try prepare(
            payload: payload, externalAAD: externalAAD, publicKey: signer.publicKey,
            keyID: keyID, algorithm: algorithm.mobileAlgorithm, options: options)
        return try prepared.complete(signer.sign)
    }

    /// Authenticate attached ML-DSA content against the trusted key and expected key ID.
    public static func verifyMLDSA(
        _ encoded: Data, externalAAD: Data = Data(), publicKey: Data, expectedKeyID: Data,
        algorithm: CoseMLDSAAlgorithm, requireUntagged: Bool = true
    ) throws(CoseErrorReason) -> Data {
        try verify(
            algorithm.mobileAlgorithm, encoded, externalAAD, publicKey, expectedKeyID,
            requireUntagged, false)
    }

    /// Derive the SHA-256 identifier of the canonical ML-DSA COSE_Key.
    public static func deriveMLDSAKeyID(
        publicKey: Data, algorithm: CoseMLDSAAlgorithm
    ) throws(CoseErrorReason) -> Data {
        try deriveKeyID(algorithm: algorithm.mobileAlgorithm, publicKey: publicKey)
    }

    /// Derive the canonical key identifier for an exact registration.
    public static func deriveKeyID(
        algorithm: CoseSign1Algorithm, publicKey: Data
    ) throws(CoseErrorReason) -> Data {
        try deriveKeyID(algorithm, publicKey)
    }

    /// Prepare an owned snapshot for external signing.
    public static func prepare(
        payload: Data, externalAAD: Data = Data(), publicKey: Data, keyID: Data,
        algorithm: CoseSign1Algorithm = .es256, options: CoseSign1Options = CoseSign1Options()
    ) throws(CoseErrorReason) -> CosePreparedSign1 {
        try prepareSign1(payload, externalAAD, publicKey, keyID, algorithm, options)
    }

    /// Sign with a P-256 private scalar or a pure ML-DSA seed. Assembly verifies the enrolled public key.
    public static func signWithCrypto(
        payload: Data, externalAAD: Data = Data(), publicKey: Data, keyID: Data, secretKey: Data,
        algorithm: CoseSign1Algorithm = .es256, options: CoseSign1Options = CoseSign1Options()
    ) throws(CoseErrorReason) -> Data {
        try signUsingCrypto(payload, externalAAD, publicKey, keyID, secretKey, algorithm, options)
    }

    /// Authenticate attached or detached content and return the protected metadata.
    public static func verifyWithMetadata(
        _ encoded: Data, detachedPayload: Data? = nil, externalAAD: Data = Data(), publicKey: Data, expectedKeyID: Data,
        algorithm: CoseSign1Algorithm = .es256, expectedType: CoseSign1Type? = nil,
        requireUntagged: Bool = true, requireLowS: Bool = true
    ) throws(CoseErrorReason) -> CoseVerifiedSign1 {
        try verifySign1(
            encoded, detachedPayload, externalAAD, publicKey, expectedKeyID, algorithm, expectedType,
            requireUntagged, requireLowS)
    }
}
