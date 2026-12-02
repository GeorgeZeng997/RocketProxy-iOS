import Foundation

enum RocketAppGroup {
    static let identifier = "group.com.rocketproxy.ios"
    static let tunnelBundleID = "com.rocketproxy.ios.PacketTunnel"
    static let defaultProxyPort = 8888
    static let defaultUIPort = 8889

    /// Returns the shared App Group container directory for CA certificates and rules.json.
    /// Falls back to the app's Documents directory when running in Simulator or without App Group entitlements.
    static func sharedDataDirectory() -> URL {
        if let groupURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: identifier) {
            let dir = groupURL.appendingPathComponent("RocketProxyData", isDirectory: true)
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            return dir
        }
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let dir = docs.appendingPathComponent("RocketProxyData", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }
}
