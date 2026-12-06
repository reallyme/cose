// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import CSecp256k1
import Foundation
import ReallyMeCose

enum FixtureError: Error { case invalidInput, invalidPayload }

func run() throws {
    secp256k1_selftest()
    guard CommandLine.arguments.count == 2 else { throw FixtureError.invalidInput }
    let fixture = try String(contentsOfFile: CommandLine.arguments[1], encoding: .utf8)
    func field(_ name: String) throws -> Data {
        let prefix = name + "="
        guard let line = fixture.split(separator: "\n").first(where: { $0.hasPrefix(prefix) }) else {
            throw FixtureError.invalidInput
        }
        let value = Array(line.dropFirst(prefix.count))
        guard value.count.isMultiple(of: 2) else { throw FixtureError.invalidInput }
        return try Data(
            stride(from: 0, to: value.count, by: 2).map { index in
                guard let byte = UInt8(String(value[index..<(index + 2)]), radix: 16) else {
                    throw FixtureError.invalidInput
                }
                return byte
            })
    }
    let payload = try CoseSign1.verify(
        field("envelope"), publicKeyX963: field("public_key"), expectedKeyID: field("kid")
    )
    guard payload == (try field("payload")) else { throw FixtureError.invalidPayload }
}

try run()
