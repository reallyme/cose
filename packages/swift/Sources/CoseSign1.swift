// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCoseFFI

extension CoseSign1 {
    private static let keyIDBytes = 32

    static func deriveKeyID(_ algorithm: CoseSign1Algorithm, _ publicKey: Data) throws(CoseErrorReason) -> Data {
        try checkABI()
        return try receive(keyIDBytes) { output in
            publicKey.withUnsafeBytes { rm_cose_derive_kid(algorithm.rawValue, input($0), output) }
        }
    }

    static func create(
        _ algorithm: CoseSign1Algorithm, _ payload: Data, _ aad: Data, _ publicKey: Data, _ keyID: Data,
        _ tagged: Bool, _ sign: @escaping (Data) throws(CoseErrorReason) -> Data
    ) throws(CoseErrorReason) -> Data {
        try checkABI()
        let capacity = rm_cose_sign1_capacity(algorithm.rawValue, payload.count)
        guard capacity > 0, aad.count <= rm_cose_sign1_max_aad() else { throw .commonResourceLimitExceeded }
        let callback = SignerContext(sign)
        return try process(payload, aad, publicKey, keyID, capacity) { content, aad, key, kid, output in
            withExtendedLifetime(callback) {
                rm_cose_sign1_create(
                    algorithm.rawValue, content, aad, key, kid, tagged, signMessage,
                    Unmanaged.passUnretained(callback).toOpaque(), output)
            }
        }
    }

    static func verify(
        _ algorithm: CoseSign1Algorithm, _ encoded: Data, _ aad: Data, _ key: Data, _ kid: Data,
        _ requireUntagged: Bool, _ requireLowS: Bool
    ) throws(CoseErrorReason) -> Data {
        try checkABI()
        guard encoded.count <= rm_cose_sign1_max_envelope(), aad.count <= rm_cose_sign1_max_aad()
        else { throw .commonResourceLimitExceeded }
        return try process(encoded, aad, key, kid, encoded.count) {
            rm_cose_sign1_verify(algorithm.rawValue, $0, $1, $2, $3, requireUntagged, requireLowS, $4)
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
        let status: Int32 =
            switch error {
            case .providerUnavailable, .sign1InvalidSignatureEncoding:
                error.rawValue
            default:
                CoseErrorReason.backendInternal.rawValue
            }
        return rm_cose_receipt(status: status, written: 0)
    }
}
