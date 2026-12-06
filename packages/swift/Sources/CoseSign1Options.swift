// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCoseFFI

/// An RFC 9596 protected typ value.
public enum CoseSign1Type: Equatable, Sendable {
    case mediaType(String)
    case contentFormat(UInt64)
}

/// Defaults describe an attached, untagged Sign1 without a certificate chain.
public struct CoseSign1Options: Sendable {
    public let detached: Bool
    public let tagged: Bool
    public let type: CoseSign1Type?
    public let x5chain: [Data]

    /// x5chain contains DER certificate bytes in leaf-first order, protected by the signature.
    public init(
        detached: Bool = false, tagged: Bool = false, type: CoseSign1Type? = nil, x5chain: [Data] = []
    ) {
        self.detached = detached
        self.tagged = tagged
        self.type = type
        self.x5chain = x5chain
    }
}

public struct CoseVerifiedSign1: Sendable {
    /// Detached verification returns nil. An attached empty payload is Data().
    public let payload: Data?
    public let type: CoseSign1Type?
    /// Only a protected x5chain is accepted. Certificate trust stays with the caller.
    public let x5chain: [Data]
}

/// The bytes and immutable inputs of a Sign1 signing operation.
public final class CosePreparedSign1 {
    public private(set) var bytesToSign: Data
    private var prepared: Data
    private let algorithm: CoseSign1Algorithm
    private let flags: UInt32

    fileprivate init(algorithm: CoseSign1Algorithm, flags: UInt32, packet: Data) throws(CoseError) {
        self.algorithm = algorithm
        self.flags = flags
        self.prepared = packet
        self.bytesToSign = try externalSign1(.prepare, algorithm, flags, packet)
    }

    deinit {
        prepared.resetBytes(in: prepared.startIndex..<prepared.endIndex)
        bytesToSign.resetBytes(in: bytesToSign.startIndex..<bytesToSign.endIndex)
    }

    /// Accepts DER for ES256 and the exact raw signature for pure ML-DSA.
    /// The signature is checked against the key supplied at preparation.
    public func finish(_ signature: Data) throws(CoseError) -> Data {
        var packet = Data(prepared.dropLast(MemoryLayout<UInt32>.size))
        defer { packet.resetBytes(in: packet.startIndex..<packet.endIndex) }
        try appendField(signature, to: &packet)
        return try externalSign1(.finish, algorithm, flags, packet)
    }
}

extension CoseSign1 {
    public static func prepare(
        payload: Data, externalAAD: Data = Data(), publicKey: Data, keyID: Data,
        algorithm: CoseSign1Algorithm = .es256, options: CoseSign1Options = CoseSign1Options()
    ) throws(CoseError) -> CosePreparedSign1 {
        var chain = Data()
        defer { chain.resetBytes(in: chain.startIndex..<chain.endIndex) }
        for certificate in options.x5chain {
            try appendField(certificate, to: &chain)
        }
        var flags: UInt32 = options.tagged ? 1 : 0
        if options.detached { flags |= 2 }
        let typ = encodeType(options.type, &flags)
        var packet = try encodePacket([payload, externalAAD, publicKey, keyID, typ, chain, Data()])
        defer { packet.resetBytes(in: packet.startIndex..<packet.endIndex) }
        return try CosePreparedSign1(algorithm: algorithm, flags: flags, packet: packet)
    }

    public static func sign(
        payload: Data, externalAAD: Data = Data(), keyID: Data, options: CoseSign1Options,
        using signer: any CoseES256Signer
    ) throws(CoseError) -> Data {
        let prepared = try prepare(
            payload: payload, externalAAD: externalAAD, publicKey: signer.publicKeyX963, keyID: keyID, options: options)
        var signature = try signer.sign(message: prepared.bytesToSign)
        defer { signature.resetBytes(in: signature.startIndex..<signature.endIndex) }
        return try prepared.finish(signature)
    }

    public static func signMLDSA(
        payload: Data, externalAAD: Data = Data(), keyID: Data, algorithm: CoseMLDSAAlgorithm,
        options: CoseSign1Options, using signer: any CoseMLDSASigner
    ) throws(CoseError) -> Data {
        let prepared = try prepare(
            payload: payload, externalAAD: externalAAD, publicKey: signer.publicKey,
            keyID: keyID, algorithm: algorithm.mobileAlgorithm, options: options)
        var signature = try signer.sign(message: prepared.bytesToSign)
        defer { signature.resetBytes(in: signature.startIndex..<signature.endIndex) }
        return try prepared.finish(signature)
    }

    public static func verifyWithMetadata(
        _ encoded: Data, detachedPayload: Data? = nil, externalAAD: Data = Data(), publicKey: Data, expectedKeyID: Data,
        algorithm: CoseSign1Algorithm = .es256, expectedType: CoseSign1Type? = nil,
        requireUntagged: Bool = true, requireLowS: Bool = true
    ) throws(CoseError) -> CoseVerifiedSign1 {
        var flags: UInt32 = detachedPayload == nil ? 0 : 2
        if requireUntagged { flags |= 4 }
        if requireLowS { flags |= 8 }
        let typ = encodeType(expectedType, &flags)
        var packet = try encodePacket([
            encoded, externalAAD, publicKey, expectedKeyID, typ, Data(), detachedPayload ?? Data(),
        ])
        defer { packet.resetBytes(in: packet.startIndex..<packet.endIndex) }
        var result = try externalSign1(.verify, algorithm, flags, packet)
        defer { result.resetBytes(in: result.startIndex..<result.endIndex) }
        guard let placement = result.first, placement == 0 || placement == 1 else { throw .backendFailure }
        var fields = result.dropFirst()
        let payload = try takeField(&fields)
        guard let typeKind = fields.first else { throw .backendFailure }
        fields = fields.dropFirst()
        let actualType: CoseSign1Type?
        switch typeKind {
        case 0: actualType = nil
        case 1:
            guard let text = String(data: try takeField(&fields), encoding: .utf8) else { throw .backendFailure }
            actualType = .mediaType(text)
        case 2:
            let numeric = try takeField(&fields)
            guard numeric.count == 8 else { throw .backendFailure }
            actualType = .contentFormat(numeric.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) })
        default: throw .backendFailure
        }
        var chain: [Data] = []
        while !fields.isEmpty {
            chain.append(try takeField(&fields))
        }
        guard (placement == 0) == chain.isEmpty else { throw .backendFailure }
        return CoseVerifiedSign1(payload: detachedPayload == nil ? payload : nil, type: actualType, x5chain: chain)
    }

    /// Derives the canonical COSE_Key identifier for any supported registration.
    public static func deriveKeyID(algorithm: CoseSign1Algorithm, publicKey: Data) throws(CoseError) -> Data {
        try checkABI()
        return try receive(32) { output in
            publicKey.withUnsafeBytes { rm_cose_derive_kid(algorithm.rawValue, input($0), output) }
        }
    }
}

private extension CoseMLDSAAlgorithm {
    var mobileAlgorithm: CoseSign1Algorithm {
        switch self {
        case .mlDsa44: .mlDsa44
        case .mlDsa65: .mlDsa65
        case .mlDsa87: .mlDsa87
        }
    }
}

private enum Phase: Int32 {
    case prepare = 0
    case finish = 1
    case verify = 2
}

private let limit = 3 * 65_536 + 8192
private let hasTypeFlag: UInt32 = 64
private let numericTypeFlag: UInt32 = 32

private func externalSign1(
    _ phase: Phase, _ algorithm: CoseSign1Algorithm, _ flags: UInt32, _ packet: Data
) throws(CoseError) -> Data {
    try checkABI()
    let capacity = min(limit, packet.count + 8192)
    return try receive(capacity) { output in
        packet.withUnsafeBytes { rm_cose_sign1_external(phase.rawValue, algorithm.rawValue, flags, input($0), output) }
    }
}

private func encodeType(_ type: CoseSign1Type?, _ flags: inout UInt32) -> Data {
    switch type {
    case .mediaType(let text):
        flags |= hasTypeFlag
        return Data(text.utf8)
    case .contentFormat(let identifier):
        flags |= hasTypeFlag | numericTypeFlag
        var number = identifier.bigEndian
        return withUnsafeBytes(of: &number) { Data($0) }
    case nil: return Data()
    }
}

private func encodePacket(_ fields: [Data]) throws(CoseError) -> Data {
    var packet = Data()
    for field in fields {
        try appendField(field, to: &packet)
    }
    return packet
}

private func appendField(_ field: Data, to packet: inout Data) throws(CoseError) {
    guard let size = UInt32(exactly: field.count), field.count <= limit - packet.count - 4 else {
        throw .resourceLimit
    }
    var prefix = size.bigEndian
    withUnsafeBytes(of: &prefix) { packet.append(contentsOf: $0) }
    packet.append(field)
}

private func takeField(_ fields: inout Data) throws(CoseError) -> Data {
    guard fields.count >= 4 else { throw .backendFailure }
    let size = fields.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    guard let count = Int(exactly: size), count <= fields.count - 4 else { throw .backendFailure }
    let payload = fields.dropFirst(4).prefix(count)
    fields = fields.dropFirst(4 + count)
    return payload.withUnsafeBytes { Data($0) }
}
