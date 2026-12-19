// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import Foundation
import os
import ReallyMeCrypto
import Security

/// Adapts an existing Secure Enclave signing key. Key enrollment, access
/// control, and any authentication context belong to the caller.
public struct SecureEnclaveSigner: CoseES256Signer {
    private enum Key: Sendable {
        case security(SecurityKey)
        case cryptoKit(SecureEnclave.P256.Signing.PrivateKey)
        case crypto(CryptoKeyHandle)
    }

    private let key: Key
    public let publicKeyX963: Data

    public init(key: SecKey) throws(CoseErrorReason) {
        let attributes = SecKeyCopyAttributes(key) as? [String: Any]
        guard attributes?[kSecAttrTokenID as String] as? String == kSecAttrTokenIDSecureEnclave as String,
            SecKeyIsAlgorithmSupported(key, .sign, .ecdsaSignatureMessageX962SHA256),
            let publicKey = SecKeyCopyPublicKey(key),
            let point = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
            point.count == 65, point.first == 4
        else {
            throw .providerUnavailable
        }
        self.key = .security(SecurityKey(key))
        self.publicKeyX963 = point
    }

    public init(key: SecureEnclave.P256.Signing.PrivateKey) {
        self.key = .cryptoKit(key)
        self.publicKeyX963 = key.publicKey.x963Representation
    }

    /// Adopts a signing handle issued by `ReallyMeP256SecureEnclaveEcdsa`.
    /// Crypto retains ownership of the enrolled key and its access control.
    public init(cryptoKeyHandle: Data, authenticationPrompt: String? = nil) throws(CoseErrorReason) {
        let handle = try CryptoKeyHandle(cryptoKeyHandle, authenticationPrompt: authenticationPrompt)
        self.key = .crypto(handle)
        self.publicKeyX963 = handle.publicKeyX963
    }

    public func sign(message: Data) throws(CoseErrorReason) -> Data {
        var der: Data
        switch key {
        case .crypto(let handle):
            return try handle.sign(message)
        case .security(let key):
            guard let signature = key.sign(message) else { throw .providerUnavailable }
            der = signature
        case .cryptoKit(let key):
            do { der = try key.signature(for: message).derRepresentation } catch { throw .providerUnavailable }
        }
        defer { der.resetBytes(in: der.startIndex..<der.endIndex) }
        do {
            return Data(try ReallyMeP256EcdsaSignature.normalizeDerLowS(Array(der)))
        } catch {
            throw .sign1InvalidSignatureEncoding
        }
    }
}

/// Retains the opaque handle rather than exporting or caching a private key.
private final class CryptoKeyHandle: Sendable {
    private static let maximumHandleBytes = 1024
    private let state: OSAllocatedUnfairLock<[UInt8]>
    private let authenticationPrompt: String?
    let publicKeyX963: Data

    init(_ handle: Data, authenticationPrompt: String?) throws(CoseErrorReason) {
        guard !handle.isEmpty, handle.count <= Self.maximumHandleBytes else { throw .commonInvalidParameter }
        var bytes = Array(handle)
        do {
            let compressed = try ReallyMeP256SecureEnclaveEcdsa.derivePublicKey(privateKeyHandle: bytes)
            publicKeyX963 = try P256.Signing.PublicKey(compressedRepresentation: Data(compressed)).x963Representation
        } catch {
            bytes.withUnsafeMutableBufferPointer { $0.update(repeating: 0) }
            throw .providerUnavailable
        }
        self.state = OSAllocatedUnfairLock(initialState: bytes)
        self.authenticationPrompt = authenticationPrompt
    }

    deinit {
        state.withLock { handle in
            handle.withUnsafeMutableBufferPointer { $0.update(repeating: 0) }
        }
    }

    func sign(_ message: Data) throws(CoseErrorReason) -> Data {
        do {
            return try state.withLock { handle in
                var signingInput = Array(message)
                defer { signingInput.withUnsafeMutableBufferPointer { $0.update(repeating: 0) } }
                var signature = try ReallyMeP256SecureEnclaveEcdsa.sign(
                    message: signingInput, privateKeyHandle: handle, authenticationPrompt: authenticationPrompt)
                defer { signature.withUnsafeMutableBufferPointer { $0.update(repeating: 0) } }
                return Data(signature)
            }
        } catch {
            throw .providerUnavailable
        }
    }
}

/// Security does not annotate SecKey as Sendable. Keep the retained handle
/// private and serialize signing calls made through this adapter.
private final class SecurityKey: @unchecked Sendable {
    private let key: SecKey
    private let lock = NSLock()

    init(_ key: SecKey) { self.key = key }

    func sign(_ message: Data) -> Data? {
        lock.withLock {
            SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, message as CFData, nil) as Data?
        }
    }
}
