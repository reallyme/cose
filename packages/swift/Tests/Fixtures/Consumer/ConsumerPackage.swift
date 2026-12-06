// swift-tools-version: 6.3
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import PackageDescription

let package = Package(
    name: "CoseConsumer",
    platforms: [.iOS(.v16), .macOS(.v13)],
    dependencies: [.package(name: "ReallyMeCose", path: "..")],
    targets: [
        .executableTarget(
            name: "CoseConsumer",
            dependencies: [.product(name: "ReallyMeCose", package: "ReallyMeCose"), "CSecp256k1"],
            path: "Sources"
        ),
        .binaryTarget(name: "CSecp256k1", path: "CSecp256k1.xcframework"),
    ]
)
