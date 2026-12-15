// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "AWSVPNMenuBar",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "AWSVPNMenuBarCore",
            targets: ["AWSVPNMenuBarCore"]
        ),
        .executable(
            name: "AWSVPNMenuBar",
            targets: ["AWSVPNMenuBar"]
        ),
    ],
    targets: [
        .target(
            name: "AWSVPNMenuBarCore",
            path: "Sources/AWSVPNMenuBarCore"
        ),
        .executableTarget(
            name: "AWSVPNMenuBar",
            dependencies: ["AWSVPNMenuBarCore"],
            path: "Sources/AWSVPNMenuBar"
        ),
        .testTarget(
            name: "AWSVPNMenuBarCoreTests",
            dependencies: ["AWSVPNMenuBarCore"],
            path: "Tests/AWSVPNMenuBarCoreTests"
        ),
        .testTarget(
            name: "AWSVPNMenuBarTests",
            dependencies: ["AWSVPNMenuBar", "AWSVPNMenuBarCore"],
            path: "Tests/AWSVPNMenuBarTests"
        ),
    ]
)
