import Foundation
import NetworkExtension
import RocketCore
import SwiftUI

enum RunningMode: String {
    case stopped = "未运行"
    case vpnTunnel = "VPN 隧道模式"
    case localProxy = "本地代理模式"
}

@MainActor
final class ProxyManager: ObservableObject {
    @Published var vpnStatus: NEVPNStatus = .disconnected
    @Published var localProxyRunning = false
    @Published var ruleSet: RuleSet = .empty
    @Published var caInfo: CAInfo?
    @Published var stats = TrafficStats(totalRequests: 0, mitmRequests: 0, modifiedRequests: 0, storedRecords: 0)
    @Published var trafficList: [TrafficSummary] = []
    @Published var lastError: String?
    @Published var toastMessage: String?

    private var vpnManager: NETunnelProviderManager?
    private var localController: RocketcoreController?
    private var pollTimer: Timer?
    private var statusObserver: NSObjectProtocol?

    var mode: RunningMode {
        if vpnStatus == .connected || vpnStatus == .connecting {
            return .vpnTunnel
        }
        if localProxyRunning {
            return .localProxy
        }
        return .stopped
    }

    var isAnyProxyActive: Bool {
        vpnStatus == .connected || localProxyRunning
    }

    init() {
        setupLocalController()
        loadInitialData()
        loadVPNManager()
        startPolling()
    }

    deinit {
        pollTimer?.invalidate()
        if let obs = statusObserver {
            NotificationCenter.default.removeObserver(obs)
        }
    }

    private func setupLocalController() {
        let dir = RocketAppGroup.sharedDataDirectory().path
        var err: NSError?
        if let ctrl = RocketcoreNewController(dir, &err) {
            self.localController = ctrl
        } else if let err = err {
            self.lastError = "初始化核心失败: \(err.localizedDescription)"
        }
    }

    func loadInitialData() {
        guard let ctrl = localController else { return }
        if let data = ctrl.getRulesJSON().data(using: .utf8),
           let decoded = try? JSONDecoder().decode(RuleSet.self, from: data) {
            self.ruleSet = decoded
        }
        if let data = ctrl.getCAInfoJSON().data(using: .utf8),
           let info = try? JSONDecoder().decode(CAInfo.self, from: data) {
            self.caInfo = info
        }
    }

    // MARK: - VPN Tunnel Mode (NEPacketTunnelProvider)

    func loadVPNManager() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            Task { @MainActor in
                guard let self = self else { return }
                if let error = error {
                    // Expected in iOS Simulator or unsigned dev builds without NetworkExtension entitlement
                    self.lastError = nil
                    print("loadAllFromPreferences note: \(error.localizedDescription)")
                    return
                }
                if let existing = managers?.first {
                    self.vpnManager = existing
                    self.vpnStatus = existing.connection.status
                    self.observeVPNStatus(existing)
                }
            }
        }
    }

    private func observeVPNStatus(_ manager: NETunnelProviderManager) {
        if let obs = statusObserver {
            NotificationCenter.default.removeObserver(obs)
        }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: manager.connection,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.vpnStatus = manager.connection.status
            }
        }
    }

    func toggleVPN() {
        if vpnStatus == .connected || vpnStatus == .connecting {
            vpnManager?.connection.stopVPNTunnel()
            return
        }

        // Stop in-app local proxy before starting extension so port 8888/8889 is free
        if localProxyRunning {
            stopLocalProxy()
        }

        let manager = vpnManager ?? NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = RocketAppGroup.tunnelBundleID
        proto.serverAddress = "127.0.0.1"
        manager.protocolConfiguration = proto
        manager.localizedDescription = "RocketProxy MitM"
        manager.isEnabled = true

        manager.saveToPreferences { [weak self] saveErr in
            Task { @MainActor in
                guard let self = self else { return }
                if let saveErr = saveErr {
                    self.lastError = "VPN 配置保存失败（需要付费开发者证书或 TrollStore 权限，可改用本地代理模式）: \(saveErr.localizedDescription)"
                    return
                }
                manager.loadFromPreferences { loadErr in
                    Task { @MainActor in
                        if let loadErr = loadErr {
                            self.lastError = "加载 VPN 配置失败: \(loadErr.localizedDescription)"
                            return
                        }
                        self.vpnManager = manager
                        self.observeVPNStatus(manager)
                        do {
                            try manager.connection.startVPNTunnel()
                            self.lastError = nil
                            self.showToast("正在启动本地 MitM VPN 隧道...")
                        } catch {
                            self.lastError = "启动 VPN 失败: \(error.localizedDescription)"
                        }
                    }
                }
            }
        }
    }

    // MARK: - In-App Local Proxy Fallback (Works even without NetworkExtension entitlement)

    func toggleLocalProxy() {
        if localProxyRunning {
            stopLocalProxy()
        } else {
            startLocalProxy()
        }
    }

    func startLocalProxy() {
        if vpnStatus == .connected || vpnStatus == .connecting {
            vpnManager?.connection.stopVPNTunnel()
        }
        guard let ctrl = localController else { return }
        do {
            try ctrl.start(RocketAppGroup.defaultProxyPort, uiPort: RocketAppGroup.defaultUIPort)
            localProxyRunning = true
            lastError = nil
            showToast("本地代理已启动 127.0.0.1:\(RocketAppGroup.defaultProxyPort)")
        } catch {
            lastError = "启动本地代理失败: \(error.localizedDescription)"
        }
    }

    func stopLocalProxy() {
        try? localController?.stop()
        localProxyRunning = false
        showToast("已停止本地代理")
    }

    // MARK: - Rules Management

    func saveRules(_ updated: RuleSet, message: String = "规则已保存并生效") {
        guard let ctrl = localController,
              let data = try? JSONEncoder().encode(updated),
              let json = String(data: data, encoding: .utf8) else {
            return
        }
        do {
            try ctrl.saveRulesJSON(json)
            self.ruleSet = updated
            notifyExtensionReload()
            showToast(message)
        } catch {
            lastError = "保存规则失败: \(error.localizedDescription)"
        }
    }

    func toggleGlobalMitM(_ enabled: Bool) {
        var copy = ruleSet
        copy.mitm.enabled = enabled
        saveRules(copy, message: enabled ? "已开启 HTTPS MitM" : "已关闭 HTTPS MitM")
    }

    func addMitMHostname(_ host: String) {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        var copy = ruleSet
        copy.mitm.enabled = true
        if !copy.mitm.hostnames.contains(where: { $0.caseInsensitiveCompare(trimmed) == .orderedSame }) {
            copy.mitm.hostnames.append(trimmed)
        }
        saveRules(copy, message: "已将 \(trimmed) 加入 MitM 列表")
    }

    func exportConf() -> String {
        localController?.exportConf() ?? ""
    }

    func importConf(_ conf: String, replace: Bool) {
        guard let ctrl = localController else { return }
        do {
            try ctrl.importConf(conf, replace: replace)
            loadInitialData()
            notifyExtensionReload()
            showToast(replace ? "已覆盖导入 .conf 规则" : "已合并导入 .conf 规则")
        } catch {
            lastError = "导入 .conf 失败: \(error.localizedDescription)"
        }
    }

    func regenerateCA() {
        guard let ctrl = localController else { return }
        do {
            try ctrl.regenerateCA()
            loadInitialData()
            notifyExtensionReload()
            showToast("已重新生成 Root CA，请重新安装并信任")
        } catch {
            lastError = "重新生成 CA 失败: \(error.localizedDescription)"
        }
    }

    func dryRunScript(code: String, url: String, sampleBody: String) -> DryRunResult? {
        guard let ctrl = localController else { return nil }
        // Run directly via temporary controller or current controller
        let orig = ruleSet
        var temp = orig
        temp.scripts = [
            ScriptRule(
                id: "dryrun",
                name: "DryRun",
                enabled: true,
                type: "http-response",
                urlPattern: ".*",
                requiresBody: true,
                maxSize: 0,
                timeoutMs: 3000,
                code: code
            )
        ]
        temp.bodyRewrites = []
        temp.headerRewrites = []
        if let d = try? JSONEncoder().encode(temp), let s = String(data: d, encoding: .utf8) {
            try? ctrl.saveRulesJSON(s)
        }
        let resJSON = ctrl.evalResponseDryRun(url, body: sampleBody)
        // Restore original rules
        if let d = try? JSONEncoder().encode(orig), let s = String(data: d, encoding: .utf8) {
            try? ctrl.saveRulesJSON(s)
        }
        guard let data = resJSON.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(DryRunResult.self, from: data)
    }

    private func notifyExtensionReload() {
        guard let session = vpnManager?.connection as? NETunnelProviderSession,
              vpnStatus == .connected,
              let msg = "reload".data(using: .utf8) else {
            return
        }
        try? session.sendProviderMessage(msg, responseHandler: nil)
    }

    // MARK: - Live Traffic Polling & Detail Fetch

    private func startPolling() {
        pollTimer = Timer.scheduledTimer(withTimeInterval: 1.2, repeats: true) { [weak self] _ in
            Task { @MainActor in
                await self?.refreshTraffic()
            }
        }
    }

    func refreshTraffic() async {
        if vpnStatus == .connected {
            // Query running PacketTunnel extension's local loopback API
            await fetchFromLocalLoopbackAPI()
        } else if localProxyRunning, let ctrl = localController {
            if let data = ctrl.getTrafficListJSON().data(using: .utf8),
               let items = try? JSONDecoder().decode([TrafficSummary].self, from: data) {
                self.trafficList = items
            }
            if let data = ctrl.getStatusJSON().data(using: .utf8),
               let st = try? JSONDecoder().decode(CoreStatus.self, from: data) {
                self.stats = st.stats
                self.caInfo = st.ca
            }
        }
    }

    private func fetchFromLocalLoopbackAPI() async {
        let base = "http://127.0.0.1:\(RocketAppGroup.defaultUIPort)"
        if let url = URL(string: "\(base)/api/traffic"),
           let (data, _) = try? await URLSession.shared.data(from: url),
           let items = try? JSONDecoder().decode([TrafficSummary].self, from: data) {
            self.trafficList = items
        }
        if let url = URL(string: "\(base)/api/status"),
           let (data, _) = try? await URLSession.shared.data(from: url),
           let st = try? JSONDecoder().decode(CoreStatus.self, from: data) {
            self.stats = st.stats
            self.caInfo = st.ca
        }
    }

    func fetchTrafficDetail(id: Int64) async -> TrafficDetail? {
        if vpnStatus == .connected {
            let base = "http://127.0.0.1:\(RocketAppGroup.defaultUIPort)"
            if let url = URL(string: "\(base)/api/traffic/\(id)"),
               let (data, _) = try? await URLSession.shared.data(from: url) {
                return try? JSONDecoder().decode(TrafficDetail.self, from: data)
            }
            return nil
        }
        guard let ctrl = localController,
              let data = ctrl.getTrafficDetailJSON(id).data(using: .utf8) else {
            return nil
        }
        return try? JSONDecoder().decode(TrafficDetail.self, from: data)
    }

    func clearTraffic() {
        trafficList = []
        if vpnStatus == .connected {
            if let session = vpnManager?.connection as? NETunnelProviderSession,
               let msg = "clear_traffic".data(using: .utf8) {
                try? session.sendProviderMessage(msg, responseHandler: nil)
            }
        } else {
            localController?.clearTraffic()
        }
        showToast("已清空抓包记录")
    }

    /// Ensures the local CA download server is reachable before opening Safari to install .mobileconfig.
    func mobileConfigInstallURL() -> URL? {
        if !isAnyProxyActive {
            startLocalProxy()
        }
        return URL(string: "http://127.0.0.1:\(RocketAppGroup.defaultUIPort)/ca.mobileconfig")
    }

    func showToast(_ msg: String) {
        toastMessage = msg
        Task {
            try? await Task.sleep(nanoseconds: 2_400_000_000)
            if toastMessage == msg {
                toastMessage = nil
            }
        }
    }
}
