import SwiftUI

struct RulesView: View {
    @EnvironmentObject var manager: ProxyManager
    @State private var showAddBody = false
    @State private var showAddURL = false
    @State private var showConfSheet = false

    var body: some View {
        NavigationStack {
            List {
                // Body Rewrites
                Section {
                    if manager.ruleSet.bodyRewrites.isEmpty {
                        Text("暂无正文重写规则").foregroundColor(.secondary)
                    }
                    ForEach(manager.ruleSet.bodyRewrites) { rule in
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(rule.name.isEmpty ? "正文重写" : rule.name)
                                    .font(.subheadline.weight(.semibold))
                                Text("\(rule.scope) · \(rule.mode) · \(rule.urlPattern)")
                                    .font(.caption.monospaced())
                                    .foregroundColor(.secondary)
                                    .lineLimit(1)
                                Text("\(rule.matchPattern) → \(rule.replacement)")
                                    .font(.caption2.monospaced())
                                    .foregroundColor(.purple)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Toggle("", isOn: Binding(
                                get: { rule.enabled },
                                set: { val in toggleBodyRule(rule.id, enabled: val) }
                            ))
                            .labelsHidden()
                        }
                    }
                    .onDelete(perform: deleteBodyRules)

                    Button {
                        showAddBody = true
                    } label: {
                        Label("新增正文重写规则", systemImage: "plus.circle.fill")
                    }
                } header: {
                    Text("正文重写 (Body Rewrite)")
                }

                // URL Rewrites
                Section {
                    if manager.ruleSet.urlRewrites.isEmpty {
                        Text("暂无 URL 重写规则").foregroundColor(.secondary)
                    }
                    ForEach(manager.ruleSet.urlRewrites) { rule in
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(rule.name.isEmpty ? rule.action : rule.name)
                                    .font(.subheadline.weight(.semibold))
                                Text("[\(rule.action)] \(rule.pattern)")
                                    .font(.caption.monospaced())
                                    .foregroundColor(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Toggle("", isOn: Binding(
                                get: { rule.enabled },
                                set: { val in toggleURLRule(rule.id, enabled: val) }
                            ))
                            .labelsHidden()
                        }
                    }
                    .onDelete(perform: deleteURLRules)

                    Button {
                        showAddURL = true
                    } label: {
                        Label("新增 URL 重写 / 拦截规则", systemImage: "plus.circle.fill")
                    }
                } header: {
                    Text("URL 重写 (URL Rewrite)")
                }

                // Header Rewrites summary
                Section("请求 / 响应头重写 (Header Rewrite)") {
                    if manager.ruleSet.headerRewrites.isEmpty {
                        Text("可通过 .conf 导入或 Web 面板添加").foregroundColor(.secondary)
                    }
                    ForEach(manager.ruleSet.headerRewrites) { rule in
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(rule.name.isEmpty ? rule.headerName : rule.name)
                                    .font(.subheadline.weight(.semibold))
                                Text("\(rule.scope) · \(rule.action) · \(rule.headerName): \(rule.value ?? "")")
                                    .font(.caption.monospaced())
                                    .foregroundColor(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Toggle("", isOn: Binding(
                                get: { rule.enabled },
                                set: { val in toggleHeaderRule(rule.id, enabled: val) }
                            ))
                            .labelsHidden()
                        }
                    }
                    .onDelete(perform: deleteHeaderRules)
                }
            }
            .navigationTitle("重写规则")
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button(".conf") {
                        showConfSheet = true
                    }
                }
            }
            .sheet(isPresented: $showAddBody) {
                AddBodyRuleSheet { newRule in
                    var copy = manager.ruleSet
                    copy.bodyRewrites.append(newRule)
                    manager.saveRules(copy, message: "已添加正文重写规则")
                }
            }
            .sheet(isPresented: $showAddURL) {
                AddURLRuleSheet { newRule in
                    var copy = manager.ruleSet
                    copy.urlRewrites.append(newRule)
                    manager.saveRules(copy, message: "已添加 URL 重写规则")
                }
            }
            .sheet(isPresented: $showConfSheet) {
                ConfImportExportSheet()
            }
        }
    }

    private func toggleBodyRule(_ id: String, enabled: Bool) {
        var copy = manager.ruleSet
        if let idx = copy.bodyRewrites.firstIndex(where: { $0.id == id }) {
            copy.bodyRewrites[idx].enabled = enabled
            manager.saveRules(copy)
        }
    }

    private func deleteBodyRules(at offsets: IndexSet) {
        var copy = manager.ruleSet
        copy.bodyRewrites.remove(atOffsets: offsets)
        manager.saveRules(copy, message: "已删除规则")
    }

    private func toggleURLRule(_ id: String, enabled: Bool) {
        var copy = manager.ruleSet
        if let idx = copy.urlRewrites.firstIndex(where: { $0.id == id }) {
            copy.urlRewrites[idx].enabled = enabled
            manager.saveRules(copy)
        }
    }

    private func deleteURLRules(at offsets: IndexSet) {
        var copy = manager.ruleSet
        copy.urlRewrites.remove(atOffsets: offsets)
        manager.saveRules(copy, message: "已删除规则")
    }

    private func toggleHeaderRule(_ id: String, enabled: Bool) {
        var copy = manager.ruleSet
        if let idx = copy.headerRewrites.firstIndex(where: { $0.id == id }) {
            copy.headerRewrites[idx].enabled = enabled
            manager.saveRules(copy)
        }
    }

    private func deleteHeaderRules(at offsets: IndexSet) {
        var copy = manager.ruleSet
        copy.headerRewrites.remove(atOffsets: offsets)
        manager.saveRules(copy, message: "已删除规则")
    }
}

private struct AddBodyRuleSheet: View {
    @Environment(\.dismiss) private var dismiss
    let onSave: (BodyRewriteRule) -> Void

    @State private var name = ""
    @State private var scope = "response"
    @State private var mode = "regex"
    @State private var urlPattern = "^https?://httpbin\\.org/"
    @State private var matchPattern = ""
    @State private var replacement = ""

    var body: some View {
        NavigationStack {
            Form {
                TextField("规则名称", text: $name)
                Picker("作用范围", selection: $scope) {
                    Text("响应正文 (response)").tag("response")
                    Text("请求正文 (request)").tag("request")
                }
                Picker("模式", selection: $mode) {
                    Text("正则替换 (regex)").tag("regex")
                    Text("纯文本 (plain)").tag("plain")
                    Text("JSON 深度合并 (json-merge)").tag("json-merge")
                }
                TextField("URL 匹配正则", text: $urlPattern)
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                if mode != "json-merge" {
                    TextField("匹配内容", text: $matchPattern)
                        .font(.system(.body, design: .monospaced))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                }
                Section(mode == "json-merge" ? "合并 JSON 片段" : "替换为") {
                    TextEditor(text: $replacement)
                        .font(.system(.body, design: .monospaced))
                        .frame(minHeight: 90)
                }
            }
            .navigationTitle("新增正文重写")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("取消") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        let rule = BodyRewriteRule(
                            id: "body-\(UUID().uuidString.prefix(8))",
                            name: name.isEmpty ? "正文重写" : name,
                            enabled: true,
                            scope: scope,
                            urlPattern: urlPattern,
                            mode: mode,
                            matchPattern: matchPattern,
                            replacement: replacement
                        )
                        onSave(rule)
                        dismiss()
                    }
                    .disabled(urlPattern.isEmpty)
                }
            }
        }
    }
}

private struct AddURLRuleSheet: View {
    @Environment(\.dismiss) private var dismiss
    let onSave: (URLRewriteRule) -> Void

    @State private var name = ""
    @State private var pattern = "^https?://"
    @State private var action = "302"
    @State private var replacement = ""

    private let actions = ["302", "307", "header", "reject", "reject-200", "reject-dict", "reject-array", "reject-img"]

    var body: some View {
        NavigationStack {
            Form {
                TextField("规则名称", text: $name)
                TextField("URL 正则", text: $pattern)
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Picker("动作", selection: $action) {
                    ForEach(actions, id: \.self) { Text($0).tag($0) }
                }
                TextField("目标 URL（302/307/header 必填）", text: $replacement)
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
            }
            .navigationTitle("新增 URL 规则")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("取消") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        onSave(URLRewriteRule(
                            id: "url-\(UUID().uuidString.prefix(8))",
                            name: name.isEmpty ? action : name,
                            enabled: true,
                            pattern: pattern,
                            replacement: replacement,
                            action: action
                        ))
                        dismiss()
                    }
                    .disabled(pattern.isEmpty)
                }
            }
        }
    }
}

private struct ConfImportExportSheet: View {
    @EnvironmentObject var manager: ProxyManager
    @Environment(\.dismiss) private var dismiss
    @State private var confText = ""

    var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                Text("兼容小火箭 (Shadowrocket) / Surge 的 [MITM]、[URL Rewrite]、[Header Rewrite]、[Body Rewrite]、[Script] 配置片段。")
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .padding(.horizontal)

                TextEditor(text: $confText)
                    .font(.system(.caption, design: .monospaced))
                    .padding(8)
                    .background(Color(.secondarySystemBackground))
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .padding(.horizontal)

                HStack(spacing: 12) {
                    Button("合并导入") {
                        manager.importConf(confText, replace: false)
                        dismiss()
                    }
                    .buttonStyle(.borderedProminent)

                    Button("覆盖导入", role: .destructive) {
                        manager.importConf(confText, replace: true)
                        dismiss()
                    }
                    .buttonStyle(.bordered)
                }
                .padding(.bottom)
            }
            .navigationTitle(".conf 导入/导出")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("关闭") { dismiss() } }
            }
            .onAppear {
                confText = manager.exportConf()
            }
        }
    }
}
