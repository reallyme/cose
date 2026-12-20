// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import os
import ReallyMeCoseFFI
import SwiftProtobuf

/// The bytes and immutable inputs of a Sign1 signing operation.
public final class CosePreparedSign1: Sendable {
    private struct State {
        var prepared: [UInt8]
        var publicKey: [UInt8]
        var message: [UInt8]
        var closed: Bool = false
    }

    private let state: OSAllocatedUnfairLock<State>

    /// Independent copy of the COSE Sig_structure bytes to sign.
    public var bytesToSign: Data {
        state.withLock { current in
            current.closed ? Data() : Data(current.message)
        }
    }

    fileprivate init(request: MobileCoseSign1PrepareExternalRequest, publicKey: Data) throws(CoseErrorReason) {
        var operation = MobileCoseOperationRequest()
        operation.sign1PrepareExternal = request
        defer { wipePrepareRequest(&operation.sign1PrepareExternal) }
        var result = try externalSign1(operation)
        defer { wipeOperationResult(&result) }
        guard case .sign1PrepareExternal(let value) = result.result, !value.signatureStructure.isEmpty else {
            throw .backendInternal
        }
        var encodedRequest = try encodeMessage(request)
        defer { encodedRequest.resetBytes(in: encodedRequest.startIndex..<encodedRequest.endIndex) }
        // Store uniquely owned byte arrays so copy-on-write never defeats wiping.
        self.state = OSAllocatedUnfairLock(
            initialState: State(
                prepared: Array(encodedRequest),
                publicKey: Array(publicKey),
                message: Array(value.signatureStructure)))
    }

    /// Explicitly wipe retained preparation buffers and invalidate this snapshot.
    public func close() {
        state.withLock { current in
            if current.closed { return }
            current.prepared.withUnsafeMutableBufferPointer { $0.update(repeating: 0) }
            current.message.withUnsafeMutableBufferPointer { $0.update(repeating: 0) }
            current.publicKey.withUnsafeMutableBufferPointer { $0.update(repeating: 0) }
            current.prepared.removeAll(keepingCapacity: false)
            current.message.removeAll(keepingCapacity: false)
            current.publicKey.removeAll(keepingCapacity: false)
            current.closed = true
        }
    }

    deinit {
        close()
    }

    func complete(_ sign: (Data) throws(CoseErrorReason) -> Data) throws(CoseErrorReason) -> Data {
        defer { close() }
        var message = bytesToSign
        defer { message.resetBytes(in: message.startIndex..<message.endIndex) }
        var signature = try sign(message)
        defer { signature.resetBytes(in: signature.startIndex..<signature.endIndex) }
        return try finish(signature)
    }

    /// Finish binds the signature to the original snapshot and enrolled key.
    public func finish(_ signature: Data) throws(CoseErrorReason) -> Data {
        guard signature.count <= messageLimit else { throw .commonResourceLimitExceeded }
        let snapshot: (prepared: Data, publicKey: Data)? = state.withLock { current in
            guard !current.closed else { return nil }
            return (Data(current.prepared), Data(current.publicKey))
        }
        guard var preparedCopy = snapshot?.prepared, var publicKeyCopy = snapshot?.publicKey else {
            throw .commonInvalidParameter
        }
        defer {
            preparedCopy.resetBytes(in: preparedCopy.startIndex..<preparedCopy.endIndex)
            publicKeyCopy.resetBytes(in: publicKeyCopy.startIndex..<publicKeyCopy.endIndex)
        }
        var input = MobileCoseSign1FinishExternalRequest()
        defer {
            wipePrepareRequest(&input.prepared)
            input.publicKey.resetBytes(in: input.publicKey.startIndex..<input.publicKey.endIndex)
            input.signature.resetBytes(in: input.signature.startIndex..<input.signature.endIndex)
        }
        do {
            input.prepared = try MobileCoseSign1PrepareExternalRequest(serializedBytes: preparedCopy)
        } catch { throw .backendInternal }
        input.publicKey = publicKeyCopy
        input.signature = signature
        var operation = MobileCoseOperationRequest()
        operation.sign1FinishExternal = input
        defer {
            wipePrepareRequest(&operation.sign1FinishExternal.prepared)
            operation.sign1FinishExternal.publicKey.resetBytes(
                in: operation.sign1FinishExternal.publicKey
                    .startIndex..<operation.sign1FinishExternal.publicKey.endIndex)
            operation.sign1FinishExternal.signature.resetBytes(
                in: operation.sign1FinishExternal.signature
                    .startIndex..<operation.sign1FinishExternal.signature.endIndex)
        }
        var result = try externalSign1(operation)
        defer { wipeOperationResult(&result) }
        guard case .sign1FinishExternal(let value) = result.result, !value.coseSign1.isEmpty else {
            throw .backendInternal
        }
        return Data(value.coseSign1)
    }
}

private func wipePrepareRequest(_ request: inout MobileCoseSign1PrepareExternalRequest) {
    request.payload.resetBytes(in: request.payload.startIndex..<request.payload.endIndex)
    request.externalAad.resetBytes(in: request.externalAad.startIndex..<request.externalAad.endIndex)
    request.kid.resetBytes(in: request.kid.startIndex..<request.kid.endIndex)
}

private func wipeOperationResult(_ result: inout MobileCoseOperationResult) {
    switch result.result {
    case .sign1PrepareExternal(var value):
        value.signatureStructure.resetBytes(in: value.signatureStructure.startIndex..<value.signatureStructure.endIndex)
        result.result = .sign1PrepareExternal(value)
    case .sign1FinishExternal(var value):
        value.coseSign1.resetBytes(in: value.coseSign1.startIndex..<value.coseSign1.endIndex)
        result.result = .sign1FinishExternal(value)
    case .sign1VerifyExternal(var value):
        value.verified.payload.resetBytes(in: value.verified.payload.startIndex..<value.verified.payload.endIndex)
        value.verified.kid.resetBytes(in: value.verified.kid.startIndex..<value.verified.kid.endIndex)
        result.result = .sign1VerifyExternal(value)
    case nil:
        break
    }
}

extension CoseSign1 {
    static func prepareSign1(
        _ payload: Data, _ externalAAD: Data, _ publicKey: Data, _ keyID: Data,
        _ algorithm: CoseSign1Algorithm, _ options: CoseSign1Options
    ) throws(CoseErrorReason) -> CosePreparedSign1 {
        guard options.x5chain.count <= certificateLimit else { throw .commonResourceLimitExceeded }
        try checkBudget([payload, externalAAD, publicKey, keyID], options.x5chain)
        // Preparation carries no key on the wire. Validate it before handing
        // the message to the signer, then retain it for finish verification.
        var identifier = try deriveKeyID(algorithm: algorithm, publicKey: publicKey)
        identifier.resetBytes(in: identifier.startIndex..<identifier.endIndex)
        var request = MobileCoseSign1PrepareExternalRequest()
        defer { wipePrepareRequest(&request) }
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

    static func verifySign1(
        _ encoded: Data, _ detachedPayload: Data?, _ externalAAD: Data, _ publicKey: Data, _ expectedKeyID: Data,
        _ algorithm: CoseSign1Algorithm, _ expectedType: CoseSign1Type?,
        _ requireUntagged: Bool, _ requireLowS: Bool
    ) throws(CoseErrorReason) -> CoseVerifiedSign1 {
        try checkBudget([encoded, externalAAD, publicKey, expectedKeyID, detachedPayload ?? Data()], [])
        let suite = try registration(algorithm)
        var profile = MobileCoseSign1VerifyProfileRequest()
        defer {
            profile.request.coseSign1.resetBytes(
                in: profile.request.coseSign1.startIndex..<profile.request.coseSign1.endIndex)
            profile.request.externalAad.resetBytes(
                in: profile.request.externalAad.startIndex..<profile.request.externalAad.endIndex)
            profile.request.publicKey.resetBytes(
                in: profile.request.publicKey.startIndex..<profile.request.publicKey.endIndex)
            profile.request.expectedKid.resetBytes(
                in: profile.request.expectedKid.startIndex..<profile.request.expectedKid.endIndex)
            profile.detachedPayload.resetBytes(
                in: profile.detachedPayload.startIndex..<profile.detachedPayload.endIndex)
        }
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
        defer {
            operation.sign1VerifyExternal.request.coseSign1.resetBytes(
                in: operation.sign1VerifyExternal.request.coseSign1
                    .startIndex..<operation.sign1VerifyExternal.request.coseSign1.endIndex)
            operation.sign1VerifyExternal.request.externalAad.resetBytes(
                in: operation.sign1VerifyExternal.request.externalAad
                    .startIndex..<operation.sign1VerifyExternal.request.externalAad.endIndex)
            operation.sign1VerifyExternal.request.publicKey.resetBytes(
                in: operation.sign1VerifyExternal.request.publicKey
                    .startIndex..<operation.sign1VerifyExternal.request.publicKey.endIndex)
            operation.sign1VerifyExternal.request.expectedKid.resetBytes(
                in: operation.sign1VerifyExternal.request.expectedKid
                    .startIndex..<operation.sign1VerifyExternal.request.expectedKid.endIndex)
            operation.sign1VerifyExternal.detachedPayload.resetBytes(
                in: operation.sign1VerifyExternal.detachedPayload
                    .startIndex..<operation.sign1VerifyExternal.detachedPayload.endIndex)
        }
        var result = try externalSign1(operation, requireUntagged, requireLowS)
        defer { wipeOperationResult(&result) }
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
            payload: profile.detached ? nil : Data(value.verified.payload), type: actualType,
            x5chain: value.x5Chain.certificatesDer.map { Data($0) })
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
