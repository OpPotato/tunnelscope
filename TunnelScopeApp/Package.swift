// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "TunnelScope",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "TunnelScope", targets: ["TunnelScope"]),
    ],
    targets: [
        .executableTarget(
            name: "TunnelScope",
            path: ".",
            exclude: ["Package.swift"],
            swiftSettings: [
                .enableExperimentalFeature("StrictConcurrency"),
            ]
        ),
    ]
)
