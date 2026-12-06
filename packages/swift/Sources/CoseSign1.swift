// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCoseFFI

/// A stable `CoseErrorReason` from the ReallyMe COSE protobuf contract.
public struct CoseError: Error, Equatable, Sendable {
    public let reason: Int32
    public var reasonCode: CoseErrorReason { CoseErrorReason(rawValue: reason) }

    public init(reason: Int32) { self.reason = reason }

    public static let invalidParameter = Self(reason: CoseErrorReason.commonInvalidParameter.rawValue)
    public static let invalidFormat = Self(reason: CoseErrorReason.commonInvalidFormat.rawValue)
    public static let resourceLimit = Self(reason: CoseErrorReason.commonResourceLimitExceeded.rawValue)
    public static let providerUnavailable = Self(reason: CoseErrorReason.providerUnavailable.rawValue)
    public static let backendFailure = Self(reason: CoseErrorReason.backendInternal.rawValue)
    public static let invalidSignature = Self(reason: CoseErrorReason.sign1InvalidSignature.rawValue)
    public static let invalidSignatureEncoding = Self(reason: CoseErrorReason.sign1InvalidSignatureEncoding.rawValue)
}

/// An enrolled P-256 signer. It signs the supplied message using SHA-256 and
/// returns ASN.1 DER. COSE binds the result to the corresponding public key.
public protocol CoseES256Signer: Sendable {
    var publicKeyX963: Data { get }
    func sign(message: Data) throws(CoseError) -> Data
}

/// Exact COSE registrations for pure ML-DSA as defined in the protobuf contract.
public enum CoseMLDSAAlgorithm: Int32, Sendable {
    case mlDsa44 = 1000
    case mlDsa65 = 1010
    case mlDsa87 = 1020
}

/// Sign the complete COSE Sig_structure with pure ML-DSA and an empty FIPS 204
/// context. Return the raw signature for the selected registration.
public protocol CoseMLDSASigner: Sendable {
    var publicKey: Data { get }
    func sign(message: Data) throws(CoseError) -> Data
}

public enum CoseSign1 {
    private static let es256: Int32 = 201
    private static let keyIDBytes = 32

    /// Signs attached content using ES256 and the caller's enrolled key ID.
    /// The payload and external AAD are passed through byte for byte.
    public static func sign(
        payload: Data, externalAAD: Data = Data(), keyID: Data,
        tagged: Bool = false, using signer: any CoseES256Signer
    ) throws(CoseError) -> Data {
        try create(es256, payload, externalAAD, signer.publicKeyX963, keyID, tagged, signer.sign)
    }

    /// Signs attached content with the exact ML-DSA registration supplied by the caller.
    public static func signMLDSA(
        payload: Data, externalAAD: Data = Data(), keyID: Data, algorithm: CoseMLDSAAlgorithm,
        tagged: Bool = false, using signer: any CoseMLDSASigner
    ) throws(CoseError) -> Data {
        try create(algorithm.rawValue, payload, externalAAD, signer.publicKey, keyID, tagged, signer.sign)
    }

    /// Returns the authenticated attached payload. The caller supplies both the
    /// trusted uncompressed P-256 point and its enrolled key ID. By default,
    /// the envelope must be untagged and its ES256 signature must be low-S.
    public static func verify(
        _ encoded: Data, externalAAD: Data = Data(), publicKeyX963: Data, expectedKeyID: Data,
        requireUntagged: Bool = true, requireLowS: Bool = true
    ) throws(CoseError) -> Data {
        try verify(es256, encoded, externalAAD, publicKeyX963, expectedKeyID, requireUntagged, requireLowS)
    }

    /// Verifies attached ML-DSA content using the caller's trusted key and exact registration.
    public static func verifyMLDSA(
        _ encoded: Data, externalAAD: Data = Data(), publicKey: Data, expectedKeyID: Data,
        algorithm: CoseMLDSAAlgorithm, requireUntagged: Bool = true
    ) throws(CoseError) -> Data {
        try verify(algorithm.rawValue, encoded, externalAAD, publicKey, expectedKeyID, requireUntagged, false)
    }

    /// Computes SHA-256 of the canonical public ES256 COSE_Key from an uncompressed P-256 point.
    public static func deriveKeyID(publicKeyX963: Data) throws(CoseError) -> Data {
        try deriveKeyID(es256, publicKeyX963)
    }

    /// Computes SHA-256 of the canonical public ML-DSA COSE_Key for the exact registration.
    public static func deriveMLDSAKeyID(publicKey: Data, algorithm: CoseMLDSAAlgorithm) throws(CoseError) -> Data {
        try deriveKeyID(algorithm.rawValue, publicKey)
    }

    private static func deriveKeyID(_ algorithm: Int32, _ publicKey: Data) throws(CoseError) -> Data {
        try checkABI()
        return try receive(keyIDBytes) { output in
            publicKey.withUnsafeBytes { rm_cose_derive_kid(algorithm, input($0), output) }
        }
    }

    private static func create(
        _ algorithm: Int32, _ payload: Data, _ aad: Data, _ publicKey: Data, _ keyID: Data,
        _ tagged: Bool, _ sign: @escaping (Data) throws(CoseError) -> Data
    ) throws(CoseError) -> Data {
        try checkABI()
        let capacity = rm_cose_sign1_capacity(algorithm, payload.count)
        guard capacity > 0, aad.count <= rm_cose_sign1_max_aad() else { throw .resourceLimit }
        let callback = SignerContext(sign)
        return try process(payload, aad, publicKey, keyID, capacity) { content, aad, key, kid, output in
            withExtendedLifetime(callback) {
                rm_cose_sign1_create(
                    algorithm, content, aad, key, kid, tagged, signMessage,
                    Unmanaged.passUnretained(callback).toOpaque(), output)
            }
        }
    }

    private static func verify(
        _ algorithm: Int32, _ encoded: Data, _ aad: Data, _ key: Data, _ kid: Data,
        _ requireUntagged: Bool, _ requireLowS: Bool
    ) throws(CoseError) -> Data {
        try checkABI()
        guard encoded.count <= rm_cose_sign1_max_envelope(), aad.count <= rm_cose_sign1_max_aad()
        else { throw .resourceLimit }
        return try process(encoded, aad, key, kid, encoded.count) {
            rm_cose_sign1_verify(algorithm, $0, $1, $2, $3, requireUntagged, requireLowS, $4)
        }
    }
}

func checkABI() throws(CoseError) {
    guard rm_cose_abi_version() == 4 else { throw .backendFailure }
}

func normalizeES256DER(_ signature: Data) throws(CoseError) -> Data {
    let maximumDERBytes = 72
    guard !signature.isEmpty, signature.count <= maximumDERBytes else { throw .invalidSignatureEncoding }
    try checkABI()
    return try receive(maximumDERBytes) { output in
        signature.withUnsafeBytes { rm_cose_es256_normalize_der(input($0), output) }
    }
}

private func process(
    _ content: Data, _ aad: Data, _ key: Data, _ kid: Data, _ capacity: Int,
    operation: (rm_cose_input, rm_cose_input, rm_cose_input, rm_cose_input, rm_cose_output) -> rm_cose_receipt
) throws(CoseError) -> Data {
    try receive(capacity) { output in
        content.withUnsafeBytes { content in
            aad.withUnsafeBytes { aad in
                key.withUnsafeBytes { key in
                    kid.withUnsafeBytes { kid in
                        operation(input(content), input(aad), input(key), input(kid), output)
                    }
                }
            }
        }
    }
}

func receive(
    _ capacity: Int, operation: (rm_cose_output) -> rm_cose_receipt
) throws(CoseError) -> Data {
    var output = Data(count: capacity)
    // Wipe the bridge's scratch buffer after returning an independent result.
    defer { output.resetBytes(in: 0..<capacity) }
    let receipt = output.withUnsafeMutableBytes { result in
        operation(rm_cose_output(data: result.bindMemory(to: UInt8.self).baseAddress, capacity: result.count))
    }
    guard receipt.status == 0 else { throw CoseError(reason: receipt.status) }
    guard receipt.written >= 0, receipt.written <= capacity else { throw .backendFailure }
    return output.withUnsafeBytes { bytes in
        guard let base = bytes.baseAddress, receipt.written > 0 else { return Data() }
        return Data(bytes: base, count: receipt.written)
    }
}

func input(_ bytes: UnsafeRawBufferPointer) -> rm_cose_input {
    rm_cose_input(data: bytes.bindMemory(to: UInt8.self).baseAddress, len: bytes.count)
}

private final class SignerContext {
    let sign: (Data) throws(CoseError) -> Data

    init(_ sign: @escaping (Data) throws(CoseError) -> Data) { self.sign = sign }
}

private func signMessage(
    _ opaque: UnsafeMutableRawPointer?, _ input: rm_cose_input, _ output: rm_cose_output
) -> rm_cose_receipt {
    guard let opaque, let source = input.data, input.len > 0, let destination = output.data else {
        return rm_cose_receipt(status: CoseError.backendFailure.reason, written: 0)
    }
    let context = Unmanaged<SignerContext>.fromOpaque(opaque).takeUnretainedValue()
    var message = Data(bytes: source, count: input.len)
    defer { message.resetBytes(in: message.startIndex..<message.endIndex) }
    do {
        var signature = try context.sign(message)
        defer { signature.resetBytes(in: signature.startIndex..<signature.endIndex) }
        guard signature.count <= output.capacity else {
            return rm_cose_receipt(status: CoseError.invalidSignatureEncoding.reason, written: 0)
        }
        signature.copyBytes(to: destination, count: signature.count)
        return rm_cose_receipt(status: 0, written: signature.count)
    } catch {
        return rm_cose_receipt(status: error.reason, written: 0)
    }
}
