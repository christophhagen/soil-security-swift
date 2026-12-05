// swift-tools-version: 6.2

import PackageDescription

let swiftSettings: [SwiftSetting] = [
    .enableUpcomingFeature("ApproachableConcurrency"),
]

let package = Package(
    name: "soil-security-swift",
    platforms: [
        .macOS(.v13),
        .iOS(.v16),
        .tvOS(.v16),
        .watchOS(.v9),
    ],
    products: [
        .library(
            name: "SoilSecurity",
            targets: ["SoilSecurity"]
        ),
        .library(
            name: "SoilAuthentication",
            targets: ["SoilAuthentication"]
        ),
        .library(
            name: "SoilEncryption",
            targets: ["SoilEncryption"]
        ),
        .library(
            name: "SoilAuthorization",
            targets: ["SoilAuthorization"]
        ),
    ],
    dependencies: [
        .package(url: "https://github.com/DLR-RB/soil-core-swift.git", from: "1.0.0"),
        .package(url: "https://github.com/apple/swift-crypto.git", "3.0.0"..<"6.0.0"),
    ],
    targets: [
        .target(
            name: "SoilSecurity",
            dependencies: [
                .product(name: "Soil", package: "soil-core-swift"),
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "SoilAuthentication",
            dependencies: [
                "SoilSecurity",
                .product(name: "Soil", package: "soil-core-swift"),
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "SoilEncryption",
            dependencies: [
                "SoilSecurity",
                "SoilAuthentication",
                .product(name: "Soil", package: "soil-core-swift"),
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "SoilAuthorization",
            dependencies: [
                "SoilSecurity",
                "SoilAuthentication",
                .product(name: "Soil", package: "soil-core-swift"),
            ],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "SoilTestSupport",
            dependencies: [
                .product(name: "Soil", package: "soil-core-swift"),
            ],
            path: "Tests/SoilTestSupport",
            swiftSettings: swiftSettings,
        ),
        .testTarget(
            name: "SoilSecurityTests",
            dependencies: [
                "SoilSecurity",
                "SoilTestSupport",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "Soil", package: "soil-core-swift"),
            ],
            swiftSettings: swiftSettings,
        ),
        .testTarget(
            name: "SoilAuthenticationTests",
            dependencies: [
                "SoilAuthentication",
                "SoilSecurity",
                "SoilTestSupport",
                .product(name: "Soil", package: "soil-core-swift"),
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            swiftSettings: swiftSettings,
        ),
        .testTarget(
            name: "SoilEncryptionTests",
            dependencies: [
                "SoilEncryption",
                "SoilAuthentication",
                "SoilTestSupport",
                .product(name: "Soil", package: "soil-core-swift"),
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            swiftSettings: swiftSettings,
        ),
        .testTarget(
            name: "SoilAuthorizationTests",
            dependencies: [
                "SoilAuthorization",
                "SoilAuthentication",
                "SoilEncryption",
                "SoilSecurity",
                "SoilTestSupport",
                .product(name: "Soil", package: "soil-core-swift"),
            ],
            swiftSettings: swiftSettings,
        ),
    ]
)
