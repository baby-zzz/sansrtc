// swift-tools-version:5.10
import PackageDescription

let package = Package(
    name: "SansRTC",
    platforms: [.watchOS(.v10), .macOS(.v14), .iOS(.v17)],
    products: [
        .library(name: "SansRTCAPI", targets: ["SansRTCAPI"]),
        .library(name: "SansRTC", targets: ["SansRTC"]),
    ],
    targets: [
        .target(name: "SansRTCAPI"),
        .target(name: "SansRTC", dependencies: ["SansRTCAPI"]),
        .executableTarget(name: "sansrtc-peer", dependencies: ["SansRTC"]),
        .testTarget(name: "SansRTCTests", dependencies: ["SansRTC"]),
    ]
)
