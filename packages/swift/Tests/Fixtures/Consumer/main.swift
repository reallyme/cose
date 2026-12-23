// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import CSecp256k1
import Foundation
import ReallyMeCose

enum FixtureError: Error { case invalidInput, verificationFailed, invalidPayload }

func run() throws(FixtureError) {
    secp256k1_selftest()
    guard CommandLine.arguments.count == 2 else { throw FixtureError.invalidInput }
    let fixture: String
    do {
        fixture = try String(contentsOfFile: CommandLine.arguments[1], encoding: .utf8)
    } catch {
        throw FixtureError.invalidInput
    }
    func field(_ name: String) throws(FixtureError) -> Data {
        let prefix = name + "="
        guard let line = fixture.split(separator: "\n").first(where: { $0.hasPrefix(prefix) }) else {
            throw FixtureError.invalidInput
        }
        let value = Array(line.dropFirst(prefix.count))
        guard value.count.isMultiple(of: 2) else { throw FixtureError.invalidInput }
        var bytes = Data(capacity: value.count / 2)
        for index in stride(from: 0, to: value.count, by: 2) {
            guard let byte = UInt8(String(value[index..<(index + 2)]), radix: 16) else {
                throw FixtureError.invalidInput
            }
            bytes.append(byte)
        }
        return bytes
    }
    let envelope = try field("envelope")
    let publicKey = try field("public_key")
    let keyID = try field("kid")
    let payload: Data
    do {
        payload = try CoseSign1.verify(envelope, publicKeyX963: publicKey, expectedKeyID: keyID)
    } catch {
        throw FixtureError.verificationFailed
    }
    guard payload == (try field("payload")) else { throw FixtureError.invalidPayload }
}

try run()
