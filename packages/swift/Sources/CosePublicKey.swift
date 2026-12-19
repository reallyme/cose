// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import Foundation
import ReallyMeCoseFFI

/// Public COSE_Key metadata. No private parameters are accepted or returned.
public struct CosePublicKey: Equatable, Sendable {
    /// The CoseSignatureAlgorithm protobuf registration, distinct from the IANA number.
    public let algorithm: CoseKeySignatureAlgorithm
    public var signatureRegistration: Int32 { algorithm.rawValue }
    private static let maxEncodedKey = 4096

    public init(inspecting encoded: Data) throws(CoseErrorReason) {
        guard encoded.count <= Self.maxEncodedKey else { throw .commonResourceLimitExceeded }
        try checkABI()
        let registration = encoded.withUnsafeBytes { rm_cose_public_key_registration(input($0)) }
        guard registration != 0, registration != Int32.min else { throw .backendInternal }
        guard registration > 0 else { throw CoseErrorReason(rawValue: -registration) }
        guard let value = CoseKeySignatureAlgorithm(rawValue: registration) else { throw .backendInternal }
        algorithm = value
    }
}
