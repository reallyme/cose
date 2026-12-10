// swift-tools-version: 6.3
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import PackageDescription

let packageVersion = "0.5.3"
let ffiArtifactChecksum = "709ef30f67a5dcaa6ef14a968eba272a112b2f176e1da2b241ff39ca75242b5b"
let ffiArtifactLocalPathOverride = ""
let localBuildPath =
    Context.environment["REALLYME_COSE_SWIFTPM_USE_LOCAL"] == "1" ? "build/swift/ReallyMeCoseFFI.xcframework" : ""
let localArtifactPath = ffiArtifactLocalPathOverride.isEmpty ? localBuildPath : ffiArtifactLocalPathOverride
let nativeArtifact: Target
if localArtifactPath.isEmpty {
    nativeArtifact = .binaryTarget(
        name: "ReallyMeCoseFFI",
        url:
            "https://github.com/reallyme/cose/releases/download/v\(packageVersion)/ReallyMeCoseFFI.xcframework.zip",
        checksum: ffiArtifactChecksum
    )
} else {
    nativeArtifact = .binaryTarget(name: "ReallyMeCoseFFI", path: localArtifactPath)
}

let package = Package(
    name: "ReallyMeCose",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "ReallyMeCose", targets: ["ReallyMeCose"])],
    dependencies: [
        .package(url: "https://github.com/reallyme/crypto", .upToNextMinor(from: "0.5.5")),
        .package(url: "https://github.com/reallyme/codec", .upToNextMinor(from: "0.4.8")),
    ],
    targets: [
        nativeArtifact,
        .target(
            name: "ReallyMeCose",
            dependencies: [
                "ReallyMeCoseFFI",
                .product(name: "ReallyMeCrypto", package: "crypto"),
            ],
            path: "packages/swift/Sources"),
        .testTarget(
            name: "ReallyMeCoseTests",
            dependencies: [
                "ReallyMeCose",
                .product(name: "ReallyMeCrypto", package: "crypto"),
                .product(name: "ReallyMeCodec", package: "codec"),
            ],
            path: "packages/swift/Tests",
            exclude: ["Fixtures"]),
    ]
)
