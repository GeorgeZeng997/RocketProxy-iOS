import NetworkExtension
import SwiftUI

struct HomeView: View {
    @EnvironmentObject var manager: ProxyManager
    @Environment(\.openURL) private var openURL

    var body: some View {
        NavigationStack {
            List {
                // Big Shadowrocket-style status card
                Section {
                    HStack(spacing: 14) {
                        ZStack {
                            Circle()
                                .fill(manager.isAnyProxyActive ? Color.green.opacity(0.18) : Color.blue.opacity(0.15))
                                .frame(width: 52, height: 52)
                            Image(systemName: manager.isAnyProxyActive ? "checkmark.shield.fill" : "rocket.fill")
                                .font(.title2)
                                .foregroundColor(manager.isAnyProxyActive ? .green : .blue)
                        }

                        VStack(alignment: .leading, spacing: 4) {
                            Text("RocketProxy")
                                .font(.headline)
                            Text(statusDescription)
                                .font(.subheadline)
                                .foregroundColor(manager.isAnyProxyActive ? .green : .secondary)
                        }
                        Spacer()

                        Button {
                            manager.toggleVPN()
                        } label: {
                            Text(vpnButtonLabel)
                                .font(.subheadline.weight(.semibold))
                                .padding(.horizontal, 14)
                                .padding(.vertical, 8)
                                .background(manager.vpnStatus == .connected ? Color.red : Color.blue)
                                .foregroundColor(.white)
                                .clipShape(Capsule())
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.vertical, 6)

                    Toggle(isOn: Binding(
                        get: { manager.ruleSet.mitm.enabled },
                        set: { manager.toggleGlobalMitM($0) }
                    )) {
                        Label("HTTPS 解密 (MitM)", systemImage: "lock.open.fill")
                    }
                } header: {
                    Text("全局 VPN 隧道（需要 NetworkExtension 权限）")
                }

                // Fallback local proxy mode for free Apple ID signing
                Section {
                    Toggle(isOn: Binding(
                        get: { manager.localProxyRunning },
                        set: { _ in manager.toggleLocalProxy() }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("应用内本地代理模式")
                            Text("127.0.0.1:\(RocketAppGroup.defaultProxyPort)（无付费证书可用）")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }

                    if manager.isAnyProxyActive {
                        Button {
                            if let url = URL(string: "http://127.0.0.1:\(RocketAppGroup.defaultUIPort)") {
                                openURL(url)
                            }
                        } label: {
                            Label("在 Safari 打开内置 Web 控制台", systemImage: "safari")
                        }
                    }
                } header: {
                    Text("备用模式 & Web 面板")
                }

                // Runtime Stats
                Section("实时统计") {
                    HStack {
                        statTile(title: "总请求", value: "\(manager.stats.totalRequests)", color: .primary)
                        Divider()
                        statTile(title: "MitM 解密", value: "\(manager.stats.mitmRequests)", color: .blue)
                        Divider()
                        statTile(title: "命中重写", value: "\(manager.stats.modifiedRequests)", color: .purple)
                    }
                    .padding(.vertical, 4)

                    HStack {
                        Text("已配置重写规则")
                        Spacer()
                        Text("\(manager.ruleSet.bodyRewrites.count) 正文 / \(manager.ruleSet.urlRewrites.count) URL / \(manager.ruleSet.scripts.count) 脚本")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    HStack {
                        Text("MitM 域名规则数")
                        Spacer()
                        Text("\(manager.ruleSet.mitm.hostnames.count) 条")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                }

                if let err = manager.lastError {
                    Section("提示信息") {
                        Text(err)
                            .font(.footnote)
                            .foregroundColor(.red)
                    }
                }
            }
            .navigationTitle("RocketProxy")
        }
    }

    private var statusDescription: String {
        switch manager.mode {
        case .vpnTunnel:
            return manager.vpnStatus == .connecting ? "正在建立本地 VPN 隧道..." : "VPN 隧道运行中 (127.0.0.1:8888)"
        case .localProxy:
            return "本地代理运行中 (127.0.0.1:8888)"
        case .stopped:
            return "未连接"
        }
    }

    private var vpnButtonLabel: String {
        switch manager.vpnStatus {
        case .connected: return "断开"
        case .connecting: return "连接中"
        default: return "连接"
        }
    }

    private func statTile(title: String, value: String, color: Color) -> some View {
        VStack(spacing: 4) {
            Text(value)
                .font(.title3.bold().monospacedDigit())
                .foregroundColor(color)
            Text(title)
                .font(.caption)
                .foregroundColor(.secondary)
        }
        .frame(maxWidth: .infinity)
    }
}
