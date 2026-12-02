import SwiftUI

struct MitMSetupView: View {
    @EnvironmentObject var manager: ProxyManager
    @Environment(\.openURL) private var openURL
    @State private var hostnamesText = ""

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Toggle("启用 HTTPS 解密 (MitM)", isOn: Binding(
                        get: { manager.ruleSet.mitm.enabled },
                        set: { manager.toggleGlobalMitM($0) }
                    ))
                }

                Section {
                    TextEditor(text: $hostnamesText)
                        .font(.system(.caption, design: .monospaced))
                        .frame(minHeight: 130)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)

                    Button("保存 Hostname 列表") {
                        let list = hostnamesText
                            .components(separatedBy: CharacterSet(charactersIn: "\n,"))
                            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                            .filter { !$0.isEmpty }
                        var copy = manager.ruleSet
                        copy.mitm.hostnames = list
                        manager.saveRules(copy, message: "MitM 域名列表已更新")
                    }
                } header: {
                    Text("解密域名白名单（支持 * 通配符与 - 排除前缀）")
                }

                Section("根证书 (Root CA)") {
                    if let ca = manager.caInfo {
                        LabeledContent("名称", value: ca.commonName)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("SHA-1 指纹").font(.caption).foregroundColor(.secondary)
                            Text(ca.fingerprint)
                                .font(.caption2.monospaced())
                                .textSelection(.enabled)
                        }
                    }

                    Button {
                        if let url = manager.mobileConfigInstallURL() {
                            openURL(url)
                        }
                    } label: {
                        Label("用 Safari 一键下载并安装 CA 描述文件", systemImage: "arrow.down.doc.fill")
                    }

                    Button("重新生成 Root CA", role: .destructive) {
                        manager.regenerateCA()
                    }
                }

                Section("iOS 证书信任三步指南") {
                    Text("1. 点击上方按钮，在 Safari 弹窗中点「允许」下载描述文件。")
                        .font(.footnote)
                    Text("2. 打开 系统设置 → 通用 → VPN 与设备管理，安装 RocketProxy Root CA。")
                        .font(.footnote)
                    Text("3. 打开 系统设置 → 通用 → 关于本机 → 证书信任设置，开启 RocketProxy Local Root CA 的完全信任。")
                        .font(.footnote)
                }
            }
            .navigationTitle("MitM 与证书")
            .onAppear {
                hostnamesText = manager.ruleSet.mitm.hostnames.joined(separator: "\n")
            }
        }
    }
}
