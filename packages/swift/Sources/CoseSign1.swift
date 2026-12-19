// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCoseFFI

/// An enrolled P-256 signer. It signs the supplied message using SHA-256 and
/// returns ASN.1 DER. COSE binds the result to the corresponding public key.
public protocol CoseES256Signer: Sendable {
    var publicKeyX963: Data { get }
    func sign(message: Data) throws(CoseErrorReason) -> Data
}

/// Sign the complete COSE Sig_structure with pure ML-DSA and an empty FIPS 204
/// context. Return the raw signature for the selected registration.
public protocol CoseMLDSASigner: Sendable {
    var publicKey: Data { get }
    func sign(message: Data) throws(CoseErrorReason) -> Data
}

public enum CoseSign1 {
    private static let es256 = CoseSign1Algorithm.es256.rawValue
    private static let keyIDBytes = 32

    /// Signs attached content using ES256 and the caller's enrolled key ID.
    /// The payload and external AAD are passed through byte for byte.
    public static func sign(
        payload: Data, externalAAD: Data = Data(), keyID: Data,
        tagged: Bool = false, using signer: any CoseES256Signer
    ) throws(CoseErrorReason) -> Data {
        try create(es256, payload, externalAAD, signer.publicKeyX963, keyID, tagged, signer.sign)
    }

    /// Signs attached content with the exact ML-DSA registration supplied by the caller.
    public static func signMLDSA(
        payload: Data, externalAAD: Data = Data(), keyID: Data, algorithm: CoseMLDSAAlgorithm,
        tagged: Bool = false, using signer: any CoseMLDSASigner
    ) throws(CoseErrorReason) -> Data {
        try create(algorithm.rawValue, payload, externalAAD, signer.publicKey, keyID, tagged, signer.sign)
    }

    /// Returns the authenticated attached payload. The caller supplies both the
    /// trusted uncompressed P-256 point and its enrolled key ID. By default,
    /// the envelope must be untagged and its ES256 signature must be low-S.
    public static func verify(
        _ encoded: Data, externalAAD: Data = Data(), publicKeyX963: Data, expectedKeyID: Data,
        requireUntagged: Bool = true, requireLowS: Bool = true
    ) throws(CoseErrorReason) -> Data {
        try verify(es256, encoded, externalAAD, publicKeyX963, expectedKeyID, requireUntagged, requireLowS)
    }

    /// Verifies attached ML-DSA content using the caller's trusted key and exact registration.
    public static func verifyMLDSA(
        _ encoded: Data, externalAAD: Data = Data(), publicKey: Data, expectedKeyID: Data,
        algorithm: CoseMLDSAAlgorithm, requireUntagged: Bool = true
    ) throws(CoseErrorReason) -> Data {
        try verify(algorithm.rawValue, encoded, externalAAD, publicKey, expectedKeyID, requireUntagged, false)
    }

    /// Computes SHA-256 of the canonical public ES256 COSE_Key from an uncompressed P-256 point.
    public static func deriveKeyID(publicKeyX963: Data) throws(CoseErrorReason) -> Data {
        try deriveKeyID(es256, publicKeyX963)
    }

    /// Computes SHA-256 of the canonical public ML-DSA COSE_Key for the exact registration.
    public static func deriveMLDSAKeyID(publicKey: Data, algorithm: CoseMLDSAAlgorithm) throws(CoseErrorReason) -> Data
    {
        try deriveKeyID(algorithm.rawValue, publicKey)
    }

    private static func deriveKeyID(_ algorithm: Int32, _ publicKey: Data) throws(CoseErrorReason) -> Data {
        try checkABI()
        return try receive(keyIDBytes) { output in
            publicKey.withUnsafeBytes { rm_cose_derive_kid(algorithm, input($0), output) }
        }
    }

    private static func create(
        _ algorithm: Int32, _ payload: Data, _ aad: Data, _ publicKey: Data, _ keyID: Data,
        _ tagged: Bool, _ sign: @escaping (Data) throws(CoseErrorReason) -> Data
    ) throws(CoseErrorReason) -> Data {
        try checkABI()
        let capacity = rm_cose_sign1_capacity(algorithm, payload.count)
        guard capacity > 0, aad.count <= rm_cose_sign1_max_aad() else { throw .commonResourceLimitExceeded }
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
    ) throws(CoseErrorReason) -> Data {
        try checkABI()
        guard encoded.count <= rm_cose_sign1_max_envelope(), aad.count <= rm_cose_sign1_max_aad()
        else { throw .commonResourceLimitExceeded }
        return try process(encoded, aad, key, kid, encoded.count) {
            rm_cose_sign1_verify(algorithm, $0, $1, $2, $3, requireUntagged, requireLowS, $4)
        }
    }
}

func checkABI() throws(CoseErrorReason) {
    guard rm_cose_abi_version() == coseNativeABIVersion else { throw .backendInternal }
}

private func process(
    _ content: Data, _ aad: Data, _ key: Data, _ kid: Data, _ capacity: Int,
    operation: (rm_cose_input, rm_cose_input, rm_cose_input, rm_cose_input, rm_cose_output) -> rm_cose_receipt
) throws(CoseErrorReason) -> Data {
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
) throws(CoseErrorReason) -> Data {
    var output = Data(count: capacity)
    // Wipe the bridge's scratch buffer after returning an independent result.
    defer { output.resetBytes(in: 0..<capacity) }
    let receipt = output.withUnsafeMutableBytes { result in
        operation(rm_cose_output(data: result.bindMemory(to: UInt8.self).baseAddress, capacity: result.count))
    }
    guard receipt.status == 0 else { throw CoseErrorReason(rawValue: receipt.status) }
    guard receipt.written >= 0, receipt.written <= capacity else { throw .backendInternal }
    return output.withUnsafeBytes { bytes in
        guard let base = bytes.baseAddress, receipt.written > 0 else { return Data() }
        return Data(bytes: base, count: receipt.written)
    }
}

func input(_ bytes: UnsafeRawBufferPointer) -> rm_cose_input {
    rm_cose_input(data: bytes.bindMemory(to: UInt8.self).baseAddress, len: bytes.count)
}

private final class SignerContext {
    let sign: (Data) throws(CoseErrorReason) -> Data

    init(_ sign: @escaping (Data) throws(CoseErrorReason) -> Data) { self.sign = sign }
}

private func signMessage(
    _ opaque: UnsafeMutableRawPointer?, _ input: rm_cose_input, _ output: rm_cose_output
) -> rm_cose_receipt {
    guard let opaque, let source = input.data, input.len > 0, let destination = output.data else {
        return rm_cose_receipt(status: CoseErrorReason.backendInternal.rawValue, written: 0)
    }
    let context = Unmanaged<SignerContext>.fromOpaque(opaque).takeUnretainedValue()
    var message = Data(bytes: source, count: input.len)
    defer { message.resetBytes(in: message.startIndex..<message.endIndex) }
    do {
        var signature = try context.sign(message)
        defer { signature.resetBytes(in: signature.startIndex..<signature.endIndex) }
        guard signature.count <= output.capacity else {
            return rm_cose_receipt(status: CoseErrorReason.sign1InvalidSignatureEncoding.rawValue, written: 0)
        }
        signature.copyBytes(to: destination, count: signature.count)
        return rm_cose_receipt(status: 0, written: signature.count)
    } catch {
        return rm_cose_receipt(status: error.rawValue, written: 0)
    }
}
