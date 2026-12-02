import Foundation
import NetworkExtension
import RocketCore

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var controller: RocketcoreController?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        // Keep Go heap well under iOS NetworkExtension Jetsam ceiling (~50 MB)
        RocketcoreTuneMemoryForExtension(24)

        let dataDir = RocketAppGroup.sharedDataDirectory().path
        var err: NSError?
        guard let ctrl = RocketcoreNewController(dataDir, &err) else {
            completionHandler(err ?? NSError(domain: "RocketProxy", code: 1, userInfo: [NSLocalizedDescriptionKey: "Failed to initialize RocketCore"]))
            return
        }

        let proxyPort = RocketAppGroup.defaultProxyPort
        let uiPort = RocketAppGroup.defaultUIPort
        do {
            try ctrl.start(proxyPort, uiPort: uiPort)
        } catch {
            completionHandler(error)
            return
        }
        self.controller = ctrl

        // Configure system-wide HTTP/HTTPS proxy via NEProxySettings (no heavy TUN stack needed)
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.255"])
        settings.ipv4Settings = ipv4
        settings.mtu = 1500

        let proxySettings = NEProxySettings()
        proxySettings.httpEnabled = true
        proxySettings.httpServer = NEProxyServer(address: "127.0.0.1", port: proxyPort)
        proxySettings.httpsEnabled = true
        proxySettings.httpsServer = NEProxyServer(address: "127.0.0.1", port: proxyPort)
        proxySettings.matchDomains = [""] // Intercept all domains system-wide
        proxySettings.excludeSimpleHostnames = false
        settings.proxySettings = proxySettings

        setTunnelNetworkSettings(settings) { error in
            if let error = error {
                try? ctrl.stop()
                self.controller = nil
            }
            completionHandler(error)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        try? controller?.stop()
        controller = nil
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let msg = String(data: messageData, encoding: .utf8) else {
            completionHandler?(nil)
            return
        }
        switch msg {
        case "reload":
            try? controller?.reloadRulesFromDisk()
            completionHandler?("ok".data(using: .utf8))
        case "status":
            let json = controller?.getStatusJSON() ?? "{}"
            completionHandler?(json.data(using: .utf8))
        case "clear_traffic":
            controller?.clearTraffic()
            completionHandler?("ok".data(using: .utf8))
        default:
            completionHandler?(nil)
        }
    }
}
