import SwiftUI

struct TrafficView: View {
    @EnvironmentObject var manager: ProxyManager
    @State private var searchText = ""
    @State private var filterMode = 0 // 0=all, 1=modified, 2=mitm

    private var filtered: [TrafficSummary] {
        manager.trafficList.filter { item in
            if filterMode == 1 && !item.modified { return false }
            if filterMode == 2 && !item.mitm { return false }
            if !searchText.isEmpty {
                let q = searchText.lowercased()
                return item.url.lowercased().contains(q)
                    || item.host.lowercased().contains(q)
                    || item.method.lowercased().contains(q)
            }
            return true
        }
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                Picker("过滤", selection: $filterMode) {
                    Text("全部").tag(0)
                    Text("已重写").tag(1)
                    Text("MitM").tag(2)
                }
                .pickerStyle(.segmented)
                .padding(.horizontal)
                .padding(.vertical, 8)

                if filtered.isEmpty {
                    VStack(spacing: 10) {
                        Image(systemName: "tray")
                            .font(.largeTitle)
                            .foregroundColor(.secondary)
                        Text("暂无抓包记录")
                            .foregroundColor(.secondary)
                        Text("请在首页启动 VPN 隧道或本地代理后访问网页。")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    List(filtered) { item in
                        NavigationLink(destination: TrafficDetailView(summary: item)) {
                            TrafficRow(item: item) {
                                manager.addMitMHostname(item.host)
                            }
                        }
                    }
                    .listStyle(.plain)
                }
            }
            .searchable(text: $searchText, prompt: "搜索域名或 URL")
            .navigationTitle("实时抓包")
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("清空", role: .destructive) {
                        manager.clearTraffic()
                    }
                }
            }
        }
    }
}

private struct TrafficRow: View {
    let item: TrafficSummary
    let onAddMitM: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                Text(item.method)
                    .font(.caption2.bold().monospaced())
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Color.blue.opacity(0.16))
                    .foregroundColor(.blue)
                    .clipShape(RoundedRectangle(cornerRadius: 4))

                Text("\(item.statusCode)")
                    .font(.caption2.bold().monospaced())
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(statusColor.opacity(0.16))
                    .foregroundColor(statusColor)
                    .clipShape(RoundedRectangle(cornerRadius: 4))

                if item.mitm {
                    Text("MitM")
                        .font(.caption2.bold())
                        .padding(.horizontal, 5)
                        .padding(.vertical, 2)
                        .background(Color.indigo.opacity(0.18))
                        .foregroundColor(.indigo)
                        .clipShape(RoundedRectangle(cornerRadius: 4))
                }
                if item.modified {
                    Text("重写")
                        .font(.caption2.bold())
                        .padding(.horizontal, 5)
                        .padding(.vertical, 2)
                        .background(Color.purple.opacity(0.2))
                        .foregroundColor(.purple)
                        .clipShape(RoundedRectangle(cornerRadius: 4))
                }
                if item.tunneled {
                    Button("+解密", action: onAddMitM)
                        .font(.caption2.bold())
                        .buttonStyle(.bordered)
                }
                Spacer()
                Text("\(item.durationMs)ms")
                    .font(.caption2.monospacedDigit())
                    .foregroundColor(.secondary)
            }

            Text(item.host)
                .font(.subheadline.weight(.semibold))
                .lineLimit(1)
            Text(item.url)
                .font(.caption.monospaced())
                .foregroundColor(.secondary)
                .lineLimit(1)
        }
        .padding(.vertical, 2)
    }

    private var statusColor: Color {
        switch item.statusCode {
        case 200..<300: return .green
        case 300..<400: return .orange
        case 400..<600: return .red
        default: return .secondary
        }
    }
}

struct TrafficDetailView: View {
    @EnvironmentObject var manager: ProxyManager
    let summary: TrafficSummary
    @State private var detail: TrafficDetail?
    @State private var tab = 0 // 0=body diff, 1=headers, 2=rules/logs

    var body: some View {
        VStack(spacing: 0) {
            Picker("视图", selection: $tab) {
                Text("正文对比").tag(0)
                Text("请求/响应头").tag(1)
                Text("规则与日志").tag(2)
            }
            .pickerStyle(.segmented)
            .padding()

            if let d = detail {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        if tab == 0 {
                            if d.modified {
                                codeBlock(title: "重写后响应正文 (After)", text: d.modResBody ?? "(空)", accent: .purple)
                            }
                            codeBlock(title: "原始响应正文 (Before)", text: d.bodyBinary == true ? "[二进制内容]" : (d.origResBody ?? "(空)"), accent: .blue)
                        } else if tab == 1 {
                            codeBlock(title: "响应头", text: formatHeaders(d.modResHeaders ?? d.origResHeaders), accent: .green)
                            codeBlock(title: "请求头", text: formatHeaders(d.modReqHeaders ?? d.origReqHeaders), accent: .blue)
                            if let rb = d.origReqBody, !rb.isEmpty {
                                codeBlock(title: "请求正文", text: d.modReqBody ?? rb, accent: .orange)
                            }
                        } else {
                            codeBlock(title: "URL", text: d.url, accent: .blue)
                            codeBlock(
                                title: "命中规则",
                                text: (d.matchedRules?.isEmpty == false) ? d.matchedRules!.joined(separator: "\n") : "(未命中重写规则)",
                                accent: .purple
                            )
                            codeBlock(
                                title: "JS 脚本日志",
                                text: (d.scriptLogs?.isEmpty == false) ? d.scriptLogs!.joined(separator: "\n") : "(无日志)",
                                accent: .orange
                            )
                        }
                    }
                    .padding(.horizontal)
                    .padding(.bottom, 24)
                }
            } else {
                ProgressView("加载详情...")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .navigationTitle(summary.host)
        .navigationBarTitleDisplayMode(.inline)
        .task {
            detail = await manager.fetchTrafficDetail(id: summary.id)
        }
    }

    private func codeBlock(title: String, text: String, accent: Color) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.caption.bold())
                .foregroundColor(accent)
            Text(text)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(10)
                .background(Color(.secondarySystemBackground))
                .clipShape(RoundedRectangle(cornerRadius: 8))
        }
    }

    private func formatHeaders(_ dict: [String: [String]]?) -> String {
        guard let dict = dict, !dict.isEmpty else { return "(无)" }
        return dict.keys.sorted().map { "\($0): \((dict[$0] ?? []).joined(separator: ", "))" }.joined(separator: "\n")
    }
}
