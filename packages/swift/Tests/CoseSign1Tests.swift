// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import CryptoKit
import Foundation
import ReallyMeCodec
import ReallyMeCose
import ReallyMeCrypto
import Security
import Testing

private struct FixtureSigner: CoseES256Signer {
    let publicKeyX963: Data
    let expectedMessage: Data
    let der: Data

    func sign(message: Data) throws(CoseErrorReason) -> Data {
        guard message == expectedMessage else { throw .commonInvalidParameter }
        return der
    }
}

private struct CryptoKitSigner: CoseES256Signer {
    let key = P256.Signing.PrivateKey()

    var publicKeyX963: Data { key.publicKey.x963Representation }

    func sign(message: Data) throws(CoseErrorReason) -> Data {
        do { return try key.signature(for: message).derRepresentation } catch { throw .backendInternal }
    }
}

private struct MLDSAFixtureSigner: CoseMLDSASigner {
    let publicKey: Data
    let signature: Data

    func sign(message: Data) throws(CoseErrorReason) -> Data { signature }
}

private struct PQVectors: Decodable {
    let cases: [Vector]

    struct Vector: Decodable {
        let id: String
        let publicKeyHex: String
        let kidHex: String
        let payloadHex: String
        let coseSign1Hex: String
    }
}

private func vectorURL(_ name: String) -> URL {
    let source = URL(fileURLWithPath: #filePath)
    let root = source.deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()
    return root.appendingPathComponent("vectors/\(name)")
}

@Test func matchesRustFixtureAndPreservesPayload() throws {
    let fixture = try String(contentsOf: vectorURL("mobile-es256.txt"), encoding: .utf8)
    let key = try field("public_key", in: fixture)
    #expect(try CoseSign1.deriveKeyID(publicKeyX963: key) == field("derived_kid", in: fixture))
    let kid = try field("kid", in: fixture)
    let payload = try field("payload", in: fixture)
    let expected = try field("envelope", in: fixture)
    let signer = try FixtureSigner(
        publicKeyX963: key, expectedMessage: field("sig_structure", in: fixture),
        der: field("signature_der", in: fixture))
    let encoded = try CoseSign1.sign(payload: payload, keyID: kid, using: signer)
    #expect(encoded == expected)
    #expect(try CoseSign1.verify(encoded, publicKeyX963: key, expectedKeyID: kid) == payload)
    let tagged = try CoseSign1.sign(payload: payload, keyID: kid, tagged: true, using: signer)
    #expect(throws: CoseErrorReason.commonInvalidFormat) {
        try CoseSign1.verifyWithMetadata(tagged, publicKey: key, expectedKeyID: kid)
    }
    #expect(throws: CoseErrorReason.commonResourceLimitExceeded) {
        try CoseSign1.prepare(
            payload: payload, publicKey: key, keyID: kid,
            options: CoseSign1Options(x5chain: Array(repeating: Data([1]), count: 9)))
    }
    #expect(tagged == Data([0xd2]) + expected)
    #expect(throws: CoseErrorReason.commonInvalidFormat) {
        try CoseSign1.verify(tagged, publicKeyX963: key, expectedKeyID: kid)
    }
    #expect(try CoseSign1.verify(tagged, publicKeyX963: key, expectedKeyID: kid, requireUntagged: false) == payload)
    let highS = try field("high_s_envelope", in: fixture)
    #expect(throws: CoseErrorReason.sign1InvalidSignature) {
        try CoseSign1.verify(highS, publicKeyX963: key, expectedKeyID: kid)
    }
    #expect(try CoseSign1.verify(highS, publicKeyX963: key, expectedKeyID: kid, requireLowS: false) == payload)
    let highSigner = try FixtureSigner(
        publicKeyX963: key, expectedMessage: field("sig_structure", in: fixture),
        der: field("high_s_signature_der", in: fixture))
    #expect(try CoseSign1.sign(payload: payload, keyID: kid, using: highSigner) == expected)
    let prepared = try CoseSign1.prepare(payload: payload, publicKey: key, keyID: kid)
    #expect(prepared.bytesToSign == (try field("sig_structure", in: fixture)))
    #expect(try prepared.finish(field("high_s_signature_der", in: fixture)) == expected)
    #expect(throws: CoseErrorReason.sign1InvalidSignature) {
        try CoseSign1.verify(field("tampered_envelope", in: fixture), publicKeyX963: key, expectedKeyID: kid)
    }
}

@Test func platformCryptoSignsEveryMobileSuite() throws {
    let crypto = ReallyMeCrypto()
    let codec = try ReallyMeCodec()
    let payload = Data("platform signer".utf8)
    let suites: [(CoseSign1Algorithm, ReallyMeSignatureAlgorithm)] = [
        (.es256, .ecdsaP256Sha256), (.mlDsa44, .mlDsa44), (.mlDsa65, .mlDsa65), (.mlDsa87, .mlDsa87),
    ]
    for (algorithm, cryptoAlgorithm) in suites {
        var pair = try crypto.generateKeyPair(cryptoAlgorithm)
        let providerKey = Data(pair.publicKey)
        var secret = Data(pair.secretKey)
        pair = ReallyMeSignatureKeyPair(publicKey: [], secretKey: [])
        defer { secret.resetBytes(in: secret.startIndex..<secret.endIndex) }
        let publicKey =
            algorithm == .es256
            ? try P256.Signing.PublicKey(compressedRepresentation: providerKey).x963Representation : providerKey
        let kid = try CoseSign1.deriveKeyID(algorithm: algorithm, publicKey: publicKey)
        let envelope = try CoseSign1.signWithCrypto(
            payload: payload, publicKey: publicKey, keyID: kid, secretKey: secret, algorithm: algorithm)
        let restored = Data(try codec.base64urlDecode(codec.base64urlEncode(Array(envelope))))
        #expect(restored == envelope)
        let verified = try CoseSign1.verifyWithMetadata(
            restored, publicKey: publicKey, expectedKeyID: kid, algorithm: algorithm)
        #expect(verified.payload == payload)
        #expect(throws: CoseErrorReason.commonInvalidParameter) {
            try CoseSign1.signWithCrypto(
                payload: payload, publicKey: publicKey, keyID: kid, secretKey: Data(), algorithm: algorithm)
        }
    }
}

@Test func rejectsAnInvalidCryptoSecureEnclaveHandle() {
    #expect(throws: CoseErrorReason.commonInvalidParameter) { try SecureEnclaveSigner(cryptoKeyHandle: Data()) }
    #expect(throws: CoseErrorReason.providerUnavailable) { try SecureEnclaveSigner(cryptoKeyHandle: Data([0])) }
}

@Test func mlDsaSign1AndKeyIDsMatchRustVectors() throws {
    let decoder = JSONDecoder()
    decoder.keyDecodingStrategy = .convertFromSnakeCase
    let vectors = try decoder.decode(PQVectors.self, from: Data(contentsOf: vectorURL("cose-sign1-pq.json"))).cases
    let suites: [(Int, CoseMLDSAAlgorithm, CoseSign1Algorithm, Int)] = [
        (44, .mlDsa44, .mlDsa44, 2420), (65, .mlDsa65, .mlDsa65, 3309), (87, .mlDsa87, .mlDsa87, 4627),
    ]
    for (number, algorithm, registration, signatureSize) in suites {
        let vector = try #require(vectors.first { $0.id == "cose-sign1-ml-dsa-\(number)-attached" })
        let key = try hexData(vector.publicKeyHex)
        let kid = try hexData(vector.kidHex)
        let payload = try hexData(vector.payloadHex)
        let envelope = try hexData(vector.coseSign1Hex)
        let signer = MLDSAFixtureSigner(publicKey: key, signature: Data(envelope.suffix(signatureSize)))
        #expect(try CoseSign1.deriveMLDSAKeyID(publicKey: key, algorithm: algorithm) == kid)
        #expect(
            try CoseSign1.verifyMLDSA(envelope, publicKey: key, expectedKeyID: kid, algorithm: algorithm) == payload)
        #expect(try CoseSign1.signMLDSA(payload: payload, keyID: kid, algorithm: algorithm, using: signer) == envelope)
        let prepared = try CoseSign1.prepare(payload: payload, publicKey: key, keyID: kid, algorithm: registration)
        let signature = Data(envelope.suffix(signatureSize))
        #expect(try prepared.finish(signature) == envelope)
        let tampered = try #require(vectors.first { $0.id == "cose-sign1-ml-dsa-\(number)-tampered-signature" })
        let wrongSigner = try MLDSAFixtureSigner(
            publicKey: key, signature: Data(hexData(tampered.coseSign1Hex).suffix(signatureSize)))
        #expect(throws: CoseErrorReason.sign1InvalidSignature) {
            try CoseSign1.signMLDSA(payload: payload, keyID: kid, algorithm: algorithm, using: wrongSigner)
        }
        #expect(throws: CoseErrorReason.sign1InvalidSignatureEncoding) { try prepared.finish(signature.dropLast()) }
        #expect(throws: CoseErrorReason.sign1InvalidSignatureEncoding) { try prepared.finish(signature + Data([1])) }
        let prefix = "cose-sign1-ml-dsa-\(number)-"
        for (suffix, error) in [
            ("tampered-signature", CoseErrorReason.sign1InvalidSignature),
            ("wrong-payload", .sign1InvalidSignature),
            ("truncated-signature", .sign1InvalidSignatureEncoding),
            ("extended-signature", .sign1InvalidSignatureEncoding),
        ] {
            let negative = try #require(vectors.first { $0.id == prefix + suffix })
            #expect(throws: error) {
                try CoseSign1.verifyMLDSA(
                    hexData(negative.coseSign1Hex), publicKey: key, expectedKeyID: kid, algorithm: algorithm)
            }
        }
        #expect(throws: CoseErrorReason.sign1InvalidSignature) {
            try CoseSign1.verifyMLDSA(
                envelope, externalAAD: Data([1]), publicKey: key, expectedKeyID: kid, algorithm: algorithm)
        }
    }
}

@Test func detachedSigningAuthenticatesTypeAndChain() throws {
    let key = P256.Signing.PrivateKey()
    let point = key.publicKey.x963Representation
    let payload = Data([1, 2, 3])
    let aad = Data([4, 5])
    let kid = try CoseSign1.deriveKeyID(algorithm: .es256, publicKey: point)
    let chain = [Data([0x30, 0, 1]), Data([0x30, 0, 2])]
    let typ = CoseSign1Type.mediaType("application/cwt")
    let prepared = try CoseSign1.prepare(
        payload: payload, externalAAD: aad, publicKey: point, keyID: kid,
        options: CoseSign1Options(detached: true, type: typ, x5chain: chain))
    let wrongKey = P256.Signing.PrivateKey()
    let wrongSignature = try wrongKey.signature(for: prepared.bytesToSign).derRepresentation
    #expect(throws: CoseErrorReason.sign1InvalidSignature) { try prepared.finish(wrongSignature) }
    let encoded = try prepared.finish(key.signature(for: prepared.bytesToSign).derRepresentation)
    let verified = try CoseSign1.verifyWithMetadata(
        encoded, detachedPayload: payload, externalAAD: aad, publicKey: point, expectedKeyID: kid, expectedType: typ)
    #expect(verified.type == typ)
    #expect(verified.payload == nil)
    #expect(verified.x5chain == chain)
    #expect(throws: CoseErrorReason.sign1InvalidSignature) {
        try CoseSign1.verifyWithMetadata(
            encoded, detachedPayload: Data([9]), externalAAD: aad, publicKey: point, expectedKeyID: kid,
            expectedType: typ)
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["COSE_TEST_SECURE_ENCLAVE"] == "1"))
func signsWithSecureEnclave() throws {
    try #require(SecureEnclave.isAvailable)
    let signer = SecureEnclaveSigner(key: try SecureEnclave.P256.Signing.PrivateKey())
    let kid = Data([42])
    let payload = Data("Secure Enclave Sign1".utf8)
    let envelope = try CoseSign1.sign(payload: payload, keyID: kid, using: signer)
    #expect(try CoseSign1.verify(envelope, publicKeyX963: signer.publicKeyX963, expectedKeyID: kid) == payload)
    let halfOrder = try #require(Data(base64Encoded: "f////4AAAAB//////////95zfVbTi89CedzlYX4xkqg="))
    let key = try P256.Signing.PublicKey(x963Representation: signer.publicKeyX963)
    for nonce in UInt8(0)...UInt8(31) {
        let message = payload + Data([nonce])
        let signature = try P256.Signing.ECDSASignature(derRepresentation: signer.sign(message: message))
        let s = signature.rawRepresentation.suffix(32)
        #expect(!halfOrder.lexicographicallyPrecedes(s))
        #expect(key.isValidSignature(signature, for: message))
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["COSE_TEST_SECURE_ENCLAVE"] == "1"))
func signsWithACryptoSecureEnclaveHandle() throws {
    try #require(SecureEnclave.isAvailable)
    let tag = Array("reallyme.cose.test.\(UUID())".utf8)
    let pair = try ReallyMeP256SecureEnclaveEcdsa.generateKeyPair(tag: tag, accessControl: .privateKeyUsage)
    defer {
        do {
            try ReallyMeP256SecureEnclaveEcdsa.deleteKey(privateKeyHandle: pair.privateKeyHandle)
        } catch {
            Issue.record("Could not delete the test signing key")
        }
    }
    let signer = try SecureEnclaveSigner(cryptoKeyHandle: Data(pair.privateKeyHandle))
    let kid = try CoseSign1.deriveKeyID(publicKeyX963: signer.publicKeyX963)
    let payload = Data("Crypto Secure Enclave Sign1".utf8)
    let envelope = try CoseSign1.sign(payload: payload, keyID: kid, using: signer)
    #expect(try CoseSign1.verify(envelope, publicKeyX963: signer.publicKeyX963, expectedKeyID: kid) == payload)
}

@Test func securityAdapterRejectsSoftwareKeys() throws {
    let attributes: [CFString: Any] = [
        kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits: 256,
    ]
    let key = try #require(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
    #expect(throws: CoseErrorReason.providerUnavailable) { try SecureEnclaveSigner(key: key) }
}

@Test func verifiesCryptoKitOutputAndRejectsWrongContext() throws {
    let signer = CryptoKitSigner()
    let kid = Data([1, 2, 3])
    let aad = Data([4, 5])
    let encoded = try CoseSign1.sign(payload: Data(), externalAAD: aad, keyID: kid, using: signer)
    #expect(
        try CoseSign1.verify(
            encoded, externalAAD: aad, publicKeyX963: signer.publicKeyX963,
            expectedKeyID: kid
        ).isEmpty)
    #expect(throws: CoseErrorReason.self) {
        try CoseSign1.verify(encoded, publicKeyX963: signer.publicKeyX963, expectedKeyID: kid)
    }
    #expect(throws: CoseErrorReason.commonResourceLimitExceeded) {
        try CoseSign1.sign(payload: Data(count: 65_537), keyID: kid, using: signer)
    }
    #expect(throws: CoseErrorReason.commonInvalidParameter) {
        try CoseSign1.sign(payload: Data(), keyID: Data(), using: signer)
    }
}

private func field(_ name: String, in fixture: String) throws -> Data {
    let prefix = name + "="
    let line = try #require(fixture.split(separator: "\n").first { $0.hasPrefix(prefix) })
    return try hexData(line.dropFirst(prefix.count))
}

private func hexData(_ value: some StringProtocol) throws -> Data {
    try #require(value.count.isMultiple(of: 2))
    var bytes = Data()
    var offset = value.startIndex
    while offset < value.endIndex {
        let next = value.index(offset, offsetBy: 2)
        try bytes.append(#require(UInt8(value[offset..<next], radix: 16)))
        offset = next
    }
    return bytes
}

@Test func publicKeyInspectionValidatesTheEnvelopeBeforeReturningMetadata() throws {
    let fixture = try String(contentsOf: vectorURL("mobile-es256.txt"), encoding: .utf8)
    let key = try field("public_key", in: fixture)
    try #require(key.count == 65)
    var encoded = Data([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32])
    encoded.append(key.dropFirst().prefix(32))
    encoded.append(contentsOf: [0x22, 0x58, 32])
    encoded.append(key.suffix(32))
    let inspected = try CosePublicKey(inspecting: encoded)
    #expect(inspected.algorithm == .es256)
    #expect(inspected.signatureRegistration == 201)
    for invalid: Int32 in [0, 200, 210, 220, .max] {
        #expect(CoseKeySignatureAlgorithm(rawValue: invalid) == nil)
    }
    encoded[0] = 0xa6
    encoded.append(contentsOf: [1, 2])
    #expect(throws: CoseErrorReason.self) { try CosePublicKey(inspecting: encoded) }
    #expect(throws: CoseErrorReason.commonResourceLimitExceeded) { try CosePublicKey(inspecting: Data(count: 4097)) }
    #expect(throws: CoseErrorReason.self) { try CosePublicKey(inspecting: Data()) }
}
