// swift-tools-version:5.9
// MacShield — защита Mac от удалённого взлома.
// Ядро (MacShieldCore) не зависит от интерфейса и собирается на любой платформе — его проверяют тесты.
// Приложение (MacShield, SwiftUI) собирается только на macOS: scripts/build_app.sh.
import PackageDescription

var products: [Product] = [
    .library(name: "MacShieldCore", targets: ["MacShieldCore"])
]
var targets: [Target] = [
    .target(name: "MacShieldCore", path: "Sources/MacShieldCore"),
    .testTarget(name: "MacShieldCoreTests", dependencies: ["MacShieldCore"], path: "Tests/MacShieldCoreTests")
]

#if os(macOS)
products.append(.executable(name: "MacShield", targets: ["MacShield"]))
targets.append(.executableTarget(name: "MacShield", dependencies: ["MacShieldCore"], path: "Sources/MacShield"))
#endif

let package = Package(
    name: "MacShield",
    platforms: [.macOS(.v13)],
    products: products,
    targets: targets
)
