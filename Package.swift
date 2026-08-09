// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "CFIPPicker",
    platforms: [
        .macOS(.v13)
    ],
    targets: [
        .executableTarget(
            name: "CFIPPicker",
            path: "Sources/CFIPPicker"
        )
    ]
)
