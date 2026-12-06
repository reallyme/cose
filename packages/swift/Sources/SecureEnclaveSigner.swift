// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import Foundation
import Security

/// Adapts an existing Secure Enclave signing key. Key enrollment, access
/// control, and any authentication context belong to the caller.
public struct SecureEnclaveSigner: CoseES256Signer {
    private enum Key: Sendable {
        case security(SecurityKey)
        case cryptoKit(SecureEnclave.P256.Signing.PrivateKey)
    }

    private let key: Key
    public let publicKeyX963: Data

    public init(key: SecKey) throws(CoseError) {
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

    public func sign(message: Data) throws(CoseError) -> Data {
        var der: Data
        switch key {
        case .security(let key):
            guard let signature = key.sign(message) else { throw .providerUnavailable }
            der = signature
        case .cryptoKit(let key):
            do { der = try key.signature(for: message).derRepresentation } catch { throw .providerUnavailable }
        }
        defer { der.resetBytes(in: der.startIndex..<der.endIndex) }
        return try normalizeES256DER(der)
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
