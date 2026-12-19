// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCrypto

private let signingSecretBytes = 32

extension CoseSign1 {
    /// Uses the Crypto SDK to sign a prepared Sign1 message. Pass a P-256 private
    /// scalar for ES256 or a 32-byte FIPS 204 seed for a pure ML-DSA suite.
    /// The COSE core verifies the result against `publicKey` before assembly.
    public static func signWithCrypto(
        payload: Data, externalAAD: Data = Data(), publicKey: Data, keyID: Data, secretKey: Data,
        algorithm: CoseSign1Algorithm = .es256, options: CoseSign1Options = CoseSign1Options()
    ) throws(CoseErrorReason) -> Data {
        guard secretKey.count == signingSecretBytes else { throw .commonInvalidParameter }
        let prepared = try prepare(
            payload: payload, externalAAD: externalAAD, publicKey: publicKey,
            keyID: keyID, algorithm: algorithm, options: options)
        var key = Array(secretKey)
        defer { key.withUnsafeMutableBufferPointer { $0.update(repeating: 0) } }
        var message = Array(prepared.bytesToSign)
        defer { message.withUnsafeMutableBufferPointer { $0.update(repeating: 0) } }
        var signature: [UInt8]
        do {
            signature = try ReallyMeCrypto().sign(algorithm.cryptoAlgorithm, message: message, secretKey: key)
        } catch .invalidInput {
            throw .commonInvalidParameter
        } catch {
            throw .providerUnavailable
        }
        defer { signature.withUnsafeMutableBufferPointer { $0.update(repeating: 0) } }
        var encodedSignature = Data(signature)
        defer { encodedSignature.resetBytes(in: encodedSignature.startIndex..<encodedSignature.endIndex) }
        return try prepared.finish(encodedSignature)
    }
}

private extension CoseSign1Algorithm {
    var cryptoAlgorithm: ReallyMeSignatureAlgorithm {
        switch self {
        case .es256: .ecdsaP256Sha256
        case .mlDsa44: .mlDsa44
        case .mlDsa65: .mlDsa65
        case .mlDsa87: .mlDsa87
        }
    }
}
