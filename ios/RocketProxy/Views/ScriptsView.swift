import SwiftUI

struct ScriptsView: View {
    @EnvironmentObject var manager: ProxyManager
    @State private var editingScript: ScriptRule?

    var body: some View {
        NavigationStack {
            List {
                if manager.ruleSet.scripts.isEmpty {
                    Text("暂无 JS 重写脚本，点击右上角「+」新建。")
                        .foregroundColor(.secondary)
                }
                ForEach(manager.ruleSet.scripts) { script in
                    Button {
                        editingScript = script
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(script.name)
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundColor(.primary)
                                Text("\(script.type) · \(script.urlPattern)")
                                    .font(.caption.monospaced())
                                    .foregroundColor(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Text(script.enabled ? "已启用" : "已禁用")
                                .font(.caption2.bold())
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(script.enabled ? Color.green.opacity(0.18) : Color.gray.opacity(0.18))
                                .foregroundColor(script.enabled ? .green : .secondary)
                                .clipShape(Capsule())
                        }
                    }
                }
                .onDelete { offsets in
                    var copy = manager.ruleSet
                    copy.scripts.remove(atOffsets: offsets)
                    manager.saveRules(copy, message: "已删除脚本")
                }
            }
            .navigationTitle("JS 脚本")
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button {
                        editingScript = ScriptRule(
                            id: "js-\(UUID().uuidString.prefix(8))",
                            name: "新建脚本",
                            enabled: true,
                            type: "http-response",
                            urlPattern: "^https?://httpbin\\.org/get",
                            requiresBody: true,
                            maxSize: 0,
                            timeoutMs: 3000,
                            code: """
                            let obj = JSON.parse($response.body);
                            obj.patched_by = "RocketProxy-iOS";
                            console.log("rewrote", $request.url);
                            $done({ body: JSON.stringify(obj, null, 2) });
                            """
                        )
                    } label: {
                        Image(systemName: "plus")
                    }
                }
            }
            .sheet(item: $editingScript) { sc in
                ScriptEditorSheet(script: sc) { updated in
                    var copy = manager.ruleSet
                    if let idx = copy.scripts.firstIndex(where: { $0.id == updated.id }) {
                        copy.scripts[idx] = updated
                    } else {
                        copy.scripts.append(updated)
                    }
                    manager.saveRules(copy, message: "脚本已保存并生效")
                }
            }
        }
    }
}

private struct ScriptEditorSheet: View {
    @EnvironmentObject var manager: ProxyManager
    @Environment(\.dismiss) private var dismiss
    @State var script: ScriptRule
    let onSave: (ScriptRule) -> Void

    @State private var sampleBody = #"{"status":"ok","items":["a","b"]}"#
    @State private var dryRunOutput = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("基本设置") {
                    TextField("脚本名称", text: $script.name)
                    Toggle("启用脚本", isOn: $script.enabled)
                    Picker("类型", selection: $script.type) {
                        Text("http-response").tag("http-response")
                        Text("http-request").tag("http-request")
                    }
                    TextField("URL 匹配正则", text: $script.urlPattern)
                        .font(.system(.body, design: .monospaced))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                }

                Section("代码 ($request / $response / $done)") {
                    TextEditor(text: $script.code)
                        .font(.system(.caption, design: .monospaced))
                        .frame(minHeight: 180)
                }

                Section("沙箱测试 (Dry-Run)") {
                    TextField("测试响应 JSON", text: $sampleBody)
                        .font(.system(.caption, design: .monospaced))
                    Button("运行测试") {
                        if let res = manager.dryRunScript(code: script.code, url: "https://httpbin.org/get", sampleBody: sampleBody) {
                            let logs = (res.scriptLogs ?? []).joined(separator: "\n")
                            dryRunOutput = "modified=\(res.modified)\n\(logs.isEmpty ? "" : logs + "\n")---\n\(res.body ?? "")"
                        } else {
                            dryRunOutput = "测试失败"
                        }
                    }
                    if !dryRunOutput.isEmpty {
                        Text(dryRunOutput)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
            }
            .navigationTitle("编辑 JS 脚本")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("取消") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        onSave(script)
                        dismiss()
                    }
                }
            }
        }
    }
}
