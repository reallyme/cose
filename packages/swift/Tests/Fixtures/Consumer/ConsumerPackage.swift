// swift-tools-version: 6.3
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import PackageDescription

let package = Package(
    name: "CoseConsumer",
    platforms: [.iOS(.v16), .macOS(.v13)],
    dependencies: [
        .package(name: "ReallyMeCose", path: ".."),
        .package(url: "https://github.com/reallyme/CSecp256k1", .upToNextMinor(from: "0.1.0")),
    ],
    targets: [
        .executableTarget(
            name: "CoseConsumer",
            dependencies: [
                .product(name: "ReallyMeCose", package: "ReallyMeCose"),
                .product(name: "CSecp256k1", package: "CSecp256k1"),
            ],
            path: "Sources"
        )
    ]
)
