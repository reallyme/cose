// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCoseFFI
import SwiftProtobuf

/// The bytes and immutable inputs of a Sign1 signing operation.
public final class CosePreparedSign1 {
    public private(set) var bytesToSign: Data
    private var prepared: Data
    private var publicKey: Data

    fileprivate init(request: MobileCoseSign1PrepareExternalRequest, publicKey: Data) throws(CoseErrorReason) {
        var operation = MobileCoseOperationRequest()
        operation.sign1PrepareExternal = request
        let result = try externalSign1(operation)
        guard case .sign1PrepareExternal(let value) = result.result, !value.signatureStructure.isEmpty else {
            throw .backendInternal
        }
        self.prepared = try encodeMessage(request)
        self.publicKey = publicKey
        self.bytesToSign = value.signatureStructure
    }

    deinit {
        prepared.resetBytes(in: prepared.startIndex..<prepared.endIndex)
        bytesToSign.resetBytes(in: bytesToSign.startIndex..<bytesToSign.endIndex)
        publicKey.resetBytes(in: publicKey.startIndex..<publicKey.endIndex)
    }

    /// Finish binds the signature to the original snapshot and enrolled key.
    public func finish(_ signature: Data) throws(CoseErrorReason) -> Data {
        guard signature.count <= messageLimit else { throw .commonResourceLimitExceeded }
        var input = MobileCoseSign1FinishExternalRequest()
        do {
            input.prepared = try MobileCoseSign1PrepareExternalRequest(serializedBytes: prepared)
        } catch { throw .backendInternal }
        input.publicKey = publicKey
        input.signature = signature
        var operation = MobileCoseOperationRequest()
        operation.sign1FinishExternal = input
        let result = try externalSign1(operation)
        guard case .sign1FinishExternal(let value) = result.result, !value.coseSign1.isEmpty else {
            throw .backendInternal
        }
        return value.coseSign1
    }
}

extension CoseSign1 {
    public static func prepare(
        payload: Data, externalAAD: Data = Data(), publicKey: Data, keyID: Data,
        algorithm: CoseSign1Algorithm = .es256, options: CoseSign1Options = CoseSign1Options()
    ) throws(CoseErrorReason) -> CosePreparedSign1 {
        guard options.x5chain.count <= certificateLimit else { throw .commonResourceLimitExceeded }
        try checkBudget([payload, externalAAD, publicKey, keyID], options.x5chain)
        // Preparation carries no key on the wire. Validate it before handing
        // the message to the signer, then retain it for finish verification.
        var identifier = try deriveKeyID(algorithm: algorithm, publicKey: publicKey)
        identifier.resetBytes(in: identifier.startIndex..<identifier.endIndex)
        var request = MobileCoseSign1PrepareExternalRequest()
        request.algorithm = try registration(algorithm)
        request.mode = options.detached ? .detached : .attached
        request.payload = payload
        request.externalAad = externalAAD
        request.kid = keyID
        request.options.tag = options.tagged
        request.options.x5ChainHeaderPlacement = .protected
        if !options.x5chain.isEmpty { request.options.x5Chain.certificatesDer = options.x5chain }
        if let type = options.type { request.options.protectedType = try encodeType(type) }
        return try CosePreparedSign1(request: request, publicKey: publicKey)
    }

    public static func sign(
        payload: Data, externalAAD: Data = Data(), keyID: Data, options: CoseSign1Options,
        using signer: any CoseES256Signer
    ) throws(CoseErrorReason) -> Data {
        let prepared = try prepare(
            payload: payload, externalAAD: externalAAD, publicKey: signer.publicKeyX963, keyID: keyID, options: options)
        var signature = try signer.sign(message: prepared.bytesToSign)
        defer { signature.resetBytes(in: signature.startIndex..<signature.endIndex) }
        return try prepared.finish(signature)
    }

    public static func signMLDSA(
        payload: Data, externalAAD: Data = Data(), keyID: Data, algorithm: CoseMLDSAAlgorithm,
        options: CoseSign1Options, using signer: any CoseMLDSASigner
    ) throws(CoseErrorReason) -> Data {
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
    ) throws(CoseErrorReason) -> CoseVerifiedSign1 {
        try checkBudget([encoded, externalAAD, publicKey, expectedKeyID, detachedPayload ?? Data()], [])
        let suite = try registration(algorithm)
        var profile = MobileCoseSign1VerifyProfileRequest()
        profile.request.coseSign1 = encoded
        profile.request.externalAad = externalAAD
        profile.request.publicKey = publicKey
        profile.request.expectedKid = expectedKeyID
        profile.request.requireKid = true
        profile.request.publicKeyAlgorithm = suite
        profile.request.allowedAlgorithms = [suite]
        if let expectedType { profile.request.expectedType = try encodeType(expectedType) }
        if let detachedPayload {
            profile.detached = true
            profile.detachedPayload = detachedPayload
        }
        var operation = MobileCoseOperationRequest()
        operation.sign1VerifyExternal = profile
        let result = try externalSign1(operation, requireUntagged, requireLowS)
        guard case .sign1VerifyExternal(let value) = result.result, value.hasVerified,
            value.verified.exactSignatureAlgorithm == suite,
            value.placement == (value.hasX5Chain ? .protected : .unspecified),
            value.hasX5Chain == !value.x5Chain.certificatesDer.isEmpty
        else { throw .backendInternal }
        let actualType: CoseSign1Type?
        switch value.verified.protectedType.value {
        case .mediaType(let text): actualType = .mediaType(text)
        case .contentFormat(let number): actualType = .contentFormat(number)
        case nil:
            guard !value.verified.hasProtectedType else { throw .backendInternal }
            actualType = nil
        }
        return CoseVerifiedSign1(
            payload: profile.detached ? nil : value.verified.payload, type: actualType,
            x5chain: value.x5Chain.certificatesDer)
    }

    /// Derives the canonical COSE_Key identifier for any supported registration.
    public static func deriveKeyID(algorithm: CoseSign1Algorithm, publicKey: Data) throws(CoseErrorReason) -> Data {
        try checkABI()
        return try receive(32) { output in
            publicKey.withUnsafeBytes { rm_cose_derive_kid(algorithm.rawValue, input($0), output) }
        }
    }
}

private let certificateLimit = 8
private let messageLimit = 204_800

private func registration(_ algorithm: CoseSign1Algorithm) throws(CoseErrorReason) -> MobileCoseSignatureAlgorithm {
    guard let value = MobileCoseSignatureAlgorithm(rawValue: Int(algorithm.rawValue)) else {
        throw .commonInvalidParameter
    }
    return value
}

private func checkBudget(_ fields: [Data], _ certificates: [Data]) throws(CoseErrorReason) {
    var remaining = messageLimit
    for field in fields + certificates {
        guard field.count <= remaining else { throw .commonResourceLimitExceeded }
        remaining -= field.count
    }
}

private func encodeMessage(_ message: some SwiftProtobuf.Message) throws(CoseErrorReason) -> Data {
    var encoded: Data
    do { encoded = try message.serializedData() } catch { throw .backendInternal }
    guard encoded.count <= messageLimit else {
        encoded.resetBytes(in: encoded.startIndex..<encoded.endIndex)
        throw .commonResourceLimitExceeded
    }
    return encoded
}

private func externalSign1(
    _ request: MobileCoseOperationRequest, _ requireUntagged: Bool = false, _ requireLowS: Bool = false
) throws(CoseErrorReason) -> MobileCoseOperationResult {
    try checkABI()
    var encoded = try encodeMessage(request)
    defer { encoded.resetBytes(in: encoded.startIndex..<encoded.endIndex) }
    var result = try receive(messageLimit) { output in
        encoded.withUnsafeBytes { rm_cose_sign1_protobuf(requireUntagged, requireLowS, input($0), output) }
    }
    defer { result.resetBytes(in: result.startIndex..<result.endIndex) }
    do { return try MobileCoseOperationResult(serializedBytes: result) } catch { throw .backendInternal }
}

private func encodeType(_ type: CoseSign1Type) throws(CoseErrorReason) -> MobileCoseType {
    var encoded = MobileCoseType()
    switch type {
    case .mediaType(let text):
        guard text.utf8.count <= 256 else { throw .commonResourceLimitExceeded }
        encoded.mediaType = text
    case .contentFormat(let number): encoded.contentFormat = number
    }
    return encoded
}
