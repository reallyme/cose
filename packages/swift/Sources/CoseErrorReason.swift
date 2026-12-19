// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from CoseErrorReason in cose.proto.

/// A stable protobuf reason code. Unknown code values survive transport.
public struct CoseErrorReason: RawRepresentable, Error, Equatable, Sendable {
    public let rawValue: Int32

    public init(rawValue: Int32) { self.rawValue = rawValue }

    public static let unspecified = Self(rawValue: 0)
    public static let commonCbor = Self(rawValue: 100)
    public static let commonInvalidFormat = Self(rawValue: 101)
    public static let commonResourceLimitExceeded = Self(rawValue: 102)
    public static let commonNonCanonicalCbor = Self(rawValue: 103)
    public static let commonUnexpectedCborTag = Self(rawValue: 104)
    public static let commonDuplicateMapLabel = Self(rawValue: 105)
    public static let commonMalformedProtobuf = Self(rawValue: 120)
    public static let commonMalformedJson = Self(rawValue: 121)
    public static let commonInvalidParameter = Self(rawValue: 130)
    public static let commonInvalidLength = Self(rawValue: 131)
    public static let commonInvalidEncoding = Self(rawValue: 132)
    public static let commonMissingProtectedAlgorithm = Self(rawValue: 133)
    public static let commonAuthenticationFailed = Self(rawValue: 134)
    public static let commonUnsupportedAlgorithm = Self(rawValue: 200)
    public static let providerUnavailable = Self(rawValue: 201)
    public static let providerUnsupportedThumbprintAlgorithm = Self(rawValue: 202)
    public static let commonCryptoFailed = Self(rawValue: 300)
    public static let backendInternal = Self(rawValue: 301)
    public static let backendResourceLimitExceeded = Self(rawValue: 302)
    public static let sign1KidKeyMismatch = Self(rawValue: 400)
    public static let sign1MissingPayload = Self(rawValue: 401)
    public static let sign1MissingKid = Self(rawValue: 402)
    public static let sign1KeyNotResolved = Self(rawValue: 403)
    public static let sign1UnsupportedCriticalHeader = Self(rawValue: 410)
    public static let sign1UnprotectedHeaderNotAllowed = Self(rawValue: 411)
    public static let sign1InvalidSignature = Self(rawValue: 420)
    public static let sign1MissingPrivateKey = Self(rawValue: 421)
    public static let sign1InvalidSignatureEncoding = Self(rawValue: 422)
    public static let keyMissingKeyMaterial = Self(rawValue: 500)
    public static let keyInvalidKeyMaterial = Self(rawValue: 501)
    public static let keyInvalidLength = Self(rawValue: 502)
    public static let keyAlgorithmMismatch = Self(rawValue: 503)
    public static let multikeyInvalidMultikey = Self(rawValue: 600)
    public static let encryptMissingCiphertext = Self(rawValue: 700)
    public static let encryptInvalidIv = Self(rawValue: 701)
    public static let encryptInvalidRecipient = Self(rawValue: 702)
    public static let encryptMissingEncapsulatedKey = Self(rawValue: 703)
    public static let encryptInvalidEncapsulatedKey = Self(rawValue: 704)
    public static let encryptAuthenticationFailed = Self(rawValue: 720)
    public static let encryptKeyUnwrapFailed = Self(rawValue: 721)
    public static let encryptKidMismatch = Self(rawValue: 730)
    public static let encryptMissingKid = Self(rawValue: 731)
    public static let encryptUnprotectedHeaderNotAllowed = Self(rawValue: 740)
    public static let mac0DetachedPayloadRequired = Self(rawValue: 809)
    public static let mac0InvalidTagLength = Self(rawValue: 810)
    public static let containerProfile = Self(rawValue: 905)
    public static let containerCertificateValidation = Self(rawValue: 909)
    public static let containerCertificateMismatch = Self(rawValue: 910)
    public static let containerThumbprintLength = Self(rawValue: 912)
    public static let containerSigningInput = Self(rawValue: 915)
}

/// Exact COSE registrations supported by the mobile Sign1 facade.
public enum CoseSign1Algorithm: Int32, Sendable {
    case es256 = 201
    case mlDsa44 = 1000
    case mlDsa65 = 1010
    case mlDsa87 = 1020
}

/// Pure ML-DSA registrations accepted by the external signer.
public enum CoseMLDSAAlgorithm: Int32, Sendable {
    case mlDsa44 = 1000
    case mlDsa65 = 1010
    case mlDsa87 = 1020

    var mobileAlgorithm: CoseSign1Algorithm {
        switch self {
        case .mlDsa44: .mlDsa44
        case .mlDsa65: .mlDsa65
        case .mlDsa87: .mlDsa87
        }
    }
}
