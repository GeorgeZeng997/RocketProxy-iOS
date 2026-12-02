(() => {
  const state = {
    status: null,
    rules: null,
    traffic: [],
    selectedTrafficId: null,
    selectedTrafficDetail: null,
    selectedScriptId: null,
    streamPaused: false,
    modalCtx: null,
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(el._timer);
    el._timer = setTimeout(() => el.classList.add("hidden"), 2600);
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    if (!res.ok) {
      let errMsg = res.statusText;
      try {
        const j = await res.json();
        if (j.error) errMsg = j.error;
      } catch {}
      throw new Error(errMsg);
    }
    const ct = res.headers.get("content-type") || "";
    return ct.includes("application/json") ? res.json() : res.text();
  }

  function escapeHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function uid(prefix) {
    return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
  }

  // ---- Tabs ----
  $("navTabs").addEventListener("click", (e) => {
    const btn = e.target.closest(".nav-btn");
    if (!btn) return;
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    $(`tab-${btn.dataset.tab}`).classList.add("active");
    if (btn.dataset.tab === "conf") loadCurrentConf();
  });

  $("inspSubTabs").addEventListener("click", (e) => {
    const btn = e.target.closest(".sub-tab");
    if (!btn) return;
    document.querySelectorAll(".sub-tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".sub-pane").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    $(`sub-${btn.dataset.sub}`).classList.add("active");
  });

  // ---- Status & Rules ----
  async function loadStatus() {
    state.status = await api("/api/status");
    const primaryIP = (state.status.lanIPs && state.status.lanIPs[0]) || "127.0.0.1";
    const proxyPort = state.status.proxyPort;
    $("proxyAddrInfo").textContent = `Proxy ${primaryIP}:${proxyPort}`;
    $("emptyProxyHint").textContent = `${primaryIP}:${proxyPort}`;
    $("statTotal").textContent = state.status.stats.totalRequests;
    $("statMitM").textContent = state.status.stats.mitmRequests;
    $("statMod").textContent = state.status.stats.modifiedRequests;
    $("globalMitMToggle").checked = !!state.status.mitmEnabled;

    const ca = state.status.ca;
    $("caInfoBox").innerHTML =
      `<div><b>Common Name:</b> ${escapeHtml(ca.commonName)}</div>` +
      `<div><b>SHA-1 指纹:</b> ${escapeHtml(ca.fingerprint)}</div>` +
      `<div><b>有效期:</b> ${escapeHtml(ca.notBefore.slice(0, 10))} ~ ${escapeHtml(ca.notAfter.slice(0, 10))}</div>` +
      `<div><b>已缓存动态证书数:</b> ${ca.cachedHosts}</div>` +
      `<div><b>证书目录:</b> ${escapeHtml(state.status.caDir)}</div>`;

    $("iosProxyGuide").textContent = `服务器：${primaryIP}   |   端口：${proxyPort}`;
    $("iosCertUrl").textContent = `http://${primaryIP}:${state.status.uiPort}/ca.mobileconfig`;
    $("curlExample").textContent =
      `curl -x http://127.0.0.1:${proxyPort} --cacert "${state.status.caDir}\\rootCA.crt" https://httpbin.org/get`;
  }

  async function loadRules() {
    state.rules = await api("/api/rules");
    $("globalMitMToggle").checked = !!state.rules.mitm.enabled;
    $("mitmHostnames").value = (state.rules.mitm.hostnames || []).join("\n");
    renderAllRules();
    renderScriptList();
  }

  async function saveRules(toastMsg = "规则已保存并生效") {
    state.rules = await api("/api/rules", {
      method: "PUT",
      body: JSON.stringify(state.rules),
    });
    renderAllRules();
    renderScriptList();
    loadStatus();
    showToast(toastMsg);
  }

  $("globalMitMToggle").addEventListener("change", async (e) => {
    if (!state.rules) return;
    state.rules.mitm.enabled = e.target.checked;
    await saveRules(e.target.checked ? "已开启 HTTPS MitM 解密" : "已关闭 HTTPS MitM（直通模式）");
  });

  // ---- Traffic List & SSE ----
  async function loadTraffic() {
    state.traffic = await api("/api/traffic");
    renderTrafficList();
  }

  function connectSSE() {
    const es = new EventSource("/api/traffic/stream");
    es.addEventListener("traffic", (ev) => {
      if (state.streamPaused) return;
      try {
        const item = JSON.parse(ev.data);
        state.traffic.unshift(item);
        if (state.traffic.length > 500) state.traffic.length = 500;
        renderTrafficList();
        // Increment counters locally
        $("statTotal").textContent = Number($("statTotal").textContent) + 1;
        if (item.mitm) $("statMitM").textContent = Number($("statMitM").textContent) + 1;
        if (item.modified) $("statMod").textContent = Number($("statMod").textContent) + 1;
      } catch {}
    });
    es.onerror = () => {
      es.close();
      setTimeout(connectSSE, 2000);
    };
  }

  function renderTrafficList() {
    const q = $("trafficSearch").value.trim().toLowerCase();
    const filter = $("trafficFilter").value;
    const filtered = state.traffic.filter((r) => {
      if (filter === "modified" && !r.modified) return false;
      if (filter === "mitm" && !r.mitm) return false;
      if (filter === "tunnel" && !r.tunneled) return false;
      if (q) {
        const hay = `${r.method} ${r.url} ${r.host} ${r.statusCode}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    $("trafficEmpty").classList.toggle("hidden", filtered.length > 0);
    const tbody = $("trafficTableBody");
    tbody.innerHTML = filtered
      .map((r) => {
        const sel = r.id === state.selectedTrafficId ? "selected" : "";
        const mCls =
          r.method === "GET"
            ? "badge-get"
            : r.method === "POST"
            ? "badge-post"
            : r.method === "CONNECT"
            ? "badge-connect"
            : "";
        const sCls =
          r.statusCode >= 500
            ? "badge-5xx"
            : r.statusCode >= 400
            ? "badge-4xx"
            : r.statusCode >= 300
            ? "badge-3xx"
            : r.statusCode >= 200
            ? "badge-2xx"
            : "";

        let path = r.url;
        try {
          const u = new URL(r.url);
          path = u.pathname + u.search;
        } catch {}

        const tags = [];
        if (r.mitm) tags.push(`<span class="badge badge-mitm">MitM</span>`);
        if (r.modified) tags.push(`<span class="badge badge-mod">重写</span>`);
        if (r.tunneled) {
          tags.push(`<span class="badge badge-tunnel">直通</span>`);
          tags.push(`<button class="quick-mitm-btn" data-add-host="${escapeHtml(r.host)}">+解密</button>`);
        }
        if (r.error) tags.push(`<span class="badge badge-5xx">ERR</span>`);

        return `<tr class="${sel}" data-id="${r.id}">
          <td><span class="badge ${mCls}">${escapeHtml(r.method)}</span></td>
          <td><span class="badge ${sCls}">${r.statusCode || "-"}</span></td>
          <td><div class="url-cell"><span class="url-host">${escapeHtml(r.host)}</span><span class="url-path">${escapeHtml(path)}</span></div></td>
          <td>${tags.join(" ")}</td>
          <td class="mono muted">${r.durationMs}ms</td>
        </tr>`;
      })
      .join("");
  }

  $("trafficTableBody").addEventListener("click", async (e) => {
    const addBtn = e.target.closest("[data-add-host]");
    if (addBtn) {
      e.stopPropagation();
      const host = addBtn.dataset.addHost;
      try {
        await api("/api/mitm/hostname", { method: "POST", body: JSON.stringify({ hostname: host }) });
        await loadRules();
        showToast(`已将 ${host} 加入 HTTPS MitM 解密列表`);
      } catch (err) {
        showToast("添加失败: " + err.message);
      }
      return;
    }

    const tr = e.target.closest("tr[data-id]");
    if (!tr) return;
    state.selectedTrafficId = Number(tr.dataset.id);
    renderTrafficList();
    await loadTrafficDetail(state.selectedTrafficId);
  });

  async function loadTrafficDetail(id) {
    try {
      const rec = await api(`/api/traffic/${id}`);
      state.selectedTrafficDetail = rec;
      renderTrafficDetail(rec);
    } catch (err) {
      showToast("加载详情失败: " + err.message);
    }
  }

  function formatHeaders(hdrs) {
    if (!hdrs) return "(无)";
    const keys = Object.keys(hdrs).sort();
    if (!keys.length) return "(无)";
    return keys.map((k) => `${k}: ${(hdrs[k] || []).join(", ")}`).join("\n");
  }

  function renderTrafficDetail(rec) {
    $("inspectorEmpty").classList.add("hidden");
    $("inspectorDetail").classList.remove("hidden");

    $("inspMethod").textContent = rec.method;
    $("inspStatus").textContent = rec.statusCode || "-";
    $("inspUrl").textContent = rec.url;
    $("inspMeta").innerHTML =
      `<span>耗时: <b>${rec.durationMs}ms</b></span>` +
      `<span>响应大小: <b>${rec.responseSize || 0} B</b></span>` +
      `<span>类型: <b>${escapeHtml(rec.contentType || "-")}</b></span>` +
      (rec.error ? `<span style="color:#f87171">错误: ${escapeHtml(rec.error)}</span>` : "");

    const origBody = rec.bodyBinary ? "[二进制内容，已省略显示]" : rec.origResBody || "(空)";
    const modBody = rec.modified ? (rec.bodyBinary ? "[二进制内容]" : rec.modResBody ?? "(空)") : null;

    $("inspOrigResBody").textContent = origBody;
    if (rec.modified && modBody !== null) {
      $("modResBodyCard").classList.remove("hidden");
      $("bodyDiffGrid").classList.remove("single");
      $("inspModResBody").textContent = modBody;
      $("bodyDiffSummary").textContent = "已触发重写，左右对比原始与修改后正文";
    } else {
      $("modResBodyCard").classList.add("hidden");
      $("bodyDiffGrid").classList.add("single");
      $("bodyDiffSummary").textContent = rec.tunneled ? "该连接未启用 MitM（直通隧道）" : "未触发正文重写";
    }

    $("inspOrigResHdrs").textContent = formatHeaders(rec.origResHeaders);
    if (rec.modResHeaders) {
      $("modResHdrsCard").classList.remove("hidden");
      $("inspModResHdrs").textContent = formatHeaders(rec.modResHeaders);
    } else {
      $("modResHdrsCard").classList.add("hidden");
    }

    $("inspReqHdrs").textContent = formatHeaders(rec.modReqHeaders || rec.origReqHeaders);
    $("inspReqBody").textContent = rec.modReqBody || rec.origReqBody || "(空)";

    const matched = rec.matchedRules || [];
    $("inspMatchedRules").innerHTML = matched.length
      ? matched.map((m) => `<span class="badge badge-mod">${escapeHtml(m)}</span>`).join("")
      : `<span class="muted">未命中任何重写规则</span>`;
    $("inspScriptLogs").textContent = (rec.scriptLogs || []).length ? rec.scriptLogs.join("\n") : "(无脚本日志)";
  }

  $("btnFormatJson").addEventListener("click", () => {
    ["inspOrigResBody", "inspModResBody"].forEach((id) => {
      const el = $(id);
      try {
        el.textContent = JSON.stringify(JSON.parse(el.textContent), null, 2);
      } catch {}
    });
  });

  $("trafficSearch").addEventListener("input", renderTrafficList);
  $("trafficFilter").addEventListener("change", renderTrafficList);
  $("btnPauseStream").addEventListener("click", () => {
    state.streamPaused = !state.streamPaused;
    $("btnPauseStream").textContent = state.streamPaused ? "▶ 恢复流" : "⏸ 暂停流";
  });
  $("btnClearTraffic").addEventListener("click", async () => {
    await api("/api/traffic", { method: "DELETE" });
    state.traffic = [];
    state.selectedTrafficId = null;
    renderTrafficList();
    $("inspectorEmpty").classList.remove("hidden");
    $("inspectorDetail").classList.add("hidden");
    showToast("已清空抓包记录");
  });

  // ---- Rewrite Rules Rendering & Modal ----
  function renderAllRules() {
    if (!state.rules) return;

    // Body rewrites
    $("bodyRuleList").innerHTML = (state.rules.bodyRewrites || []).length
      ? state.rules.bodyRewrites
          .map(
            (r, idx) => `<div class="rule-item ${r.enabled ? "" : "disabled"}">
            <div class="rule-info">
              <div class="rule-title">
                <span class="badge badge-mod">${escapeHtml(r.scope || "response")}</span>
                <span class="badge badge-mitm">${escapeHtml(r.mode || "regex")}</span>
                <span>${escapeHtml(r.name || "未命名规则")}</span>
              </div>
              <div class="rule-pattern">URL: ${escapeHtml(r.urlPattern)}</div>
              <div class="rule-pattern">${r.mode === "json-merge" ? "合并 JSON: " : `匹配: ${escapeHtml(r.matchPattern)}  →  `}${escapeHtml(r.replacement)}</div>
            </div>
            <div class="rule-actions">
              <button class="btn btn-sm" data-toggle="bodyRewrites:${idx}">${r.enabled ? "禁用" : "启用"}</button>
              <button class="btn btn-sm" data-edit="body:${idx}">编辑</button>
              <button class="btn btn-sm btn-danger" data-del="bodyRewrites:${idx}">删除</button>
            </div>
          </div>`
          )
          .join("")
      : `<div class="muted">暂无正文重写规则</div>`;

    // URL rewrites
    $("urlRuleList").innerHTML = (state.rules.urlRewrites || []).length
      ? state.rules.urlRewrites
          .map(
            (r, idx) => `<div class="rule-item ${r.enabled ? "" : "disabled"}">
            <div class="rule-info">
              <div class="rule-title">
                <span class="badge badge-3xx">${escapeHtml(r.action)}</span>
                <span>${escapeHtml(r.name || "未命名 URL 规则")}</span>
              </div>
              <div class="rule-pattern">${escapeHtml(r.pattern)} ${r.replacement ? " → " + escapeHtml(r.replacement) : ""}</div>
            </div>
            <div class="rule-actions">
              <button class="btn btn-sm" data-toggle="urlRewrites:${idx}">${r.enabled ? "禁用" : "启用"}</button>
              <button class="btn btn-sm" data-edit="url:${idx}">编辑</button>
              <button class="btn btn-sm btn-danger" data-del="urlRewrites:${idx}">删除</button>
            </div>
          </div>`
          )
          .join("")
      : `<div class="muted">暂无 URL 重写规则</div>`;

    // Header rewrites
    $("headerRuleList").innerHTML = (state.rules.headerRewrites || []).length
      ? state.rules.headerRewrites
          .map(
            (r, idx) => `<div class="rule-item ${r.enabled ? "" : "disabled"}">
            <div class="rule-info">
              <div class="rule-title">
                <span class="badge badge-get">${escapeHtml(r.scope)}</span>
                <span class="badge">${escapeHtml(r.action)}</span>
                <span>${escapeHtml(r.name || r.headerName)}</span>
              </div>
              <div class="rule-pattern">URL: ${escapeHtml(r.urlPattern)} | Header: <b>${escapeHtml(r.headerName)}</b> = ${escapeHtml(r.value || "")}</div>
            </div>
            <div class="rule-actions">
              <button class="btn btn-sm" data-toggle="headerRewrites:${idx}">${r.enabled ? "禁用" : "启用"}</button>
              <button class="btn btn-sm" data-edit="header:${idx}">编辑</button>
              <button class="btn btn-sm btn-danger" data-del="headerRewrites:${idx}">删除</button>
            </div>
          </div>`
          )
          .join("")
      : `<div class="muted">暂无头部重写规则</div>`;
  }

  $("tab-rewrites").addEventListener("click", async (e) => {
    const tBtn = e.target.closest("[data-toggle]");
    if (tBtn) {
      const [key, idx] = tBtn.dataset.toggle.split(":");
      state.rules[key][Number(idx)].enabled = !state.rules[key][Number(idx)].enabled;
      await saveRules();
      return;
    }
    const dBtn = e.target.closest("[data-del]");
    if (dBtn) {
      const [key, idx] = dBtn.dataset.del.split(":");
      state.rules[key].splice(Number(idx), 1);
      await saveRules("规则已删除");
      return;
    }
    const eBtn = e.target.closest("[data-edit]");
    if (eBtn) {
      const [kind, idx] = eBtn.dataset.edit.split(":");
      openRuleModal(kind, Number(idx));
    }
  });

  $("btnAddBodyRule").addEventListener("click", () => openRuleModal("body", -1));
  $("btnAddUrlRule").addEventListener("click", () => openRuleModal("url", -1));
  $("btnAddHeaderRule").addEventListener("click", () => openRuleModal("header", -1));

  function openRuleModal(kind, idx) {
    state.modalCtx = { kind, idx };
    const body = $("modalBody");
    if (kind === "body") {
      const r = idx >= 0 ? state.rules.bodyRewrites[idx] : { name: "", enabled: true, scope: "response", urlPattern: "^https?://", mode: "regex", matchPattern: "", replacement: "" };
      $("modalTitle").textContent = idx >= 0 ? "编辑正文重写规则" : "新增正文重写规则";
      body.innerHTML = `
        <div class="field"><label>规则名称</label><input id="mName" class="input" value="${escapeHtml(r.name)}" /></div>
        <div class="form-grid">
          <div class="field"><label>作用范围</label><select id="mScope" class="select">
            <option value="response" ${r.scope === "response" ? "selected" : ""}>响应正文 (response)</option>
            <option value="request" ${r.scope === "request" ? "selected" : ""}>请求正文 (request)</option>
          </select></div>
          <div class="field"><label>替换模式</label><select id="mMode" class="select">
            <option value="regex" ${r.mode === "regex" ? "selected" : ""}>正则替换 (regex)</option>
            <option value="plain" ${r.mode === "plain" ? "selected" : ""}>纯文本替换 (plain)</option>
            <option value="json-merge" ${r.mode === "json-merge" ? "selected" : ""}>JSON 深度合并 (json-merge)</option>
          </select></div>
        </div>
        <div class="field"><label>URL 匹配正则</label><input id="mUrl" class="input mono" value="${escapeHtml(r.urlPattern)}" /></div>
        <div class="field"><label>匹配内容（regex / plain 模式必填；json-merge 可留空）</label><input id="mMatch" class="input mono" value="${escapeHtml(r.matchPattern)}" /></div>
        <div class="field"><label>替换为（或 json-merge 的 JSON 片段）</label><textarea id="mRep" class="code-textarea" rows="4">${escapeHtml(r.replacement)}</textarea></div>
      `;
    } else if (kind === "url") {
      const r = idx >= 0 ? state.rules.urlRewrites[idx] : { name: "", enabled: true, pattern: "^https?://", replacement: "", action: "302" };
      $("modalTitle").textContent = idx >= 0 ? "编辑 URL 规则" : "新增 URL 规则";
      body.innerHTML = `
        <div class="field"><label>规则名称</label><input id="mName" class="input" value="${escapeHtml(r.name)}" /></div>
        <div class="field"><label>URL 匹配正则</label><input id="mUrl" class="input mono" value="${escapeHtml(r.pattern)}" /></div>
        <div class="field"><label>动作类型</label><select id="mAction" class="select">
          ${["302", "307", "header", "reject", "reject-200", "reject-dict", "reject-array", "reject-img"]
            .map((a) => `<option value="${a}" ${r.action === a ? "selected" : ""}>${a}</option>`)
            .join("")}
        </select></div>
        <div class="field"><label>目标 URL（302 / 307 / header 必填，支持 $1 捕获组）</label><input id="mRep" class="input mono" value="${escapeHtml(r.replacement)}" /></div>
      `;
    } else {
      const r = idx >= 0 ? state.rules.headerRewrites[idx] : { name: "", enabled: true, scope: "response", urlPattern: "^https?://", action: "add", headerName: "", matchPattern: "", value: "" };
      $("modalTitle").textContent = idx >= 0 ? "编辑头部规则" : "新增头部规则";
      body.innerHTML = `
        <div class="field"><label>规则名称</label><input id="mName" class="input" value="${escapeHtml(r.name)}" /></div>
        <div class="form-grid">
          <div class="field"><label>范围</label><select id="mScope" class="select">
            <option value="response" ${r.scope === "response" ? "selected" : ""}>响应头 (response)</option>
            <option value="request" ${r.scope === "request" ? "selected" : ""}>请求头 (request)</option>
          </select></div>
          <div class="field"><label>动作</label><select id="mAction" class="select">
            ${["add", "replace", "replace-regex", "delete"]
              .map((a) => `<option value="${a}" ${r.action === a ? "selected" : ""}>${a}</option>`)
              .join("")}
          </select></div>
        </div>
        <div class="field"><label>URL 匹配正则</label><input id="mUrl" class="input mono" value="${escapeHtml(r.urlPattern)}" /></div>
        <div class="field"><label>Header 名称</label><input id="mHdr" class="input mono" value="${escapeHtml(r.headerName)}" /></div>
        <div class="field"><label>正则匹配（仅 replace-regex 填写）</label><input id="mMatch" class="input mono" value="${escapeHtml(r.matchPattern || "")}" /></div>
        <div class="field"><label>Header 值（delete 可留空）</label><input id="mVal" class="input mono" value="${escapeHtml(r.value || "")}" /></div>
      `;
    }
    $("ruleModal").classList.remove("hidden");
  }

  function closeModal() {
    $("ruleModal").classList.add("hidden");
  }
  $("btnCloseModal").addEventListener("click", closeModal);
  $("btnCancelModal").addEventListener("click", closeModal);

  $("btnSaveModal").addEventListener("click", async () => {
    const { kind, idx } = state.modalCtx;
    if (kind === "body") {
      const item = {
        id: idx >= 0 ? state.rules.bodyRewrites[idx].id : uid("body"),
        name: $("mName").value.trim(),
        enabled: idx >= 0 ? state.rules.bodyRewrites[idx].enabled : true,
        scope: $("mScope").value,
        mode: $("mMode").value,
        urlPattern: $("mUrl").value.trim(),
        matchPattern: $("mMatch").value,
        replacement: $("mRep").value,
      };
      if (idx >= 0) state.rules.bodyRewrites[idx] = item;
      else state.rules.bodyRewrites.push(item);
    } else if (kind === "url") {
      const item = {
        id: idx >= 0 ? state.rules.urlRewrites[idx].id : uid("url"),
        name: $("mName").value.trim(),
        enabled: idx >= 0 ? state.rules.urlRewrites[idx].enabled : true,
        pattern: $("mUrl").value.trim(),
        action: $("mAction").value,
        replacement: $("mRep").value.trim(),
      };
      if (idx >= 0) state.rules.urlRewrites[idx] = item;
      else state.rules.urlRewrites.push(item);
    } else {
      const item = {
        id: idx >= 0 ? state.rules.headerRewrites[idx].id : uid("hdr"),
        name: $("mName").value.trim(),
        enabled: idx >= 0 ? state.rules.headerRewrites[idx].enabled : true,
        scope: $("mScope").value,
        action: $("mAction").value,
        urlPattern: $("mUrl").value.trim(),
        headerName: $("mHdr").value.trim(),
        matchPattern: $("mMatch").value,
        value: $("mVal").value,
      };
      if (idx >= 0) state.rules.headerRewrites[idx] = item;
      else state.rules.headerRewrites.push(item);
    }
    closeModal();
    await saveRules();
  });

  // ---- JS Scripts ----
  function renderScriptList() {
    const list = state.rules?.scripts || [];
    $("scriptList").innerHTML = list.length
      ? list
          .map(
            (s) => `<div class="script-item ${s.id === state.selectedScriptId ? "active" : ""}" data-sid="${escapeHtml(s.id)}">
            <div class="rule-title">
              <span class="badge ${s.enabled ? "badge-2xx" : "badge-tunnel"}">${s.enabled ? "ON" : "OFF"}</span>
              <span>${escapeHtml(s.name)}</span>
            </div>
            <div class="rule-pattern">${escapeHtml(s.type)} | ${escapeHtml(s.urlPattern)}</div>
          </div>`
          )
          .join("")
      : `<div class="muted">暂无脚本</div>`;
  }

  $("scriptList").addEventListener("click", (e) => {
    const el = e.target.closest("[data-sid]");
    if (!el) return;
    selectScript(el.dataset.sid);
  });

  function selectScript(id) {
    state.selectedScriptId = id;
    const sc = (state.rules.scripts || []).find((s) => s.id === id);
    renderScriptList();
    if (!sc) {
      $("scriptEditorEmpty").classList.remove("hidden");
      $("scriptEditorForm").classList.add("hidden");
      return;
    }
    $("scriptEditorEmpty").classList.add("hidden");
    $("scriptEditorForm").classList.remove("hidden");
    $("scName").value = sc.name;
    $("scType").value = sc.type || "http-response";
    $("scPattern").value = sc.urlPattern;
    $("scCode").value = sc.code;
    $("scEnabled").checked = !!sc.enabled;
  }

  $("btnAddScript").addEventListener("click", async () => {
    const sc = {
      id: uid("js"),
      name: "新建重写脚本",
      enabled: true,
      type: "http-response",
      urlPattern: "^https?://httpbin\\.org/get",
      requiresBody: true,
      timeoutMs: 3000,
      code: `let body = JSON.parse($response.body);\nbody.rewritten = true;\nconsole.log("脚本执行成功");\n$done({ body: JSON.stringify(body, null, 2) });`,
    };
    state.rules.scripts.push(sc);
    await saveRules("已新建脚本");
    selectScript(sc.id);
  });

  $("btnSaveScript").addEventListener("click", async () => {
    const sc = state.rules.scripts.find((s) => s.id === state.selectedScriptId);
    if (!sc) return;
    sc.name = $("scName").value.trim() || "未命名脚本";
    sc.type = $("scType").value;
    sc.urlPattern = $("scPattern").value.trim();
    sc.code = $("scCode").value;
    sc.enabled = $("scEnabled").checked;
    await saveRules("脚本已保存并生效");
  });

  $("btnDeleteScript").addEventListener("click", async () => {
    state.rules.scripts = state.rules.scripts.filter((s) => s.id !== state.selectedScriptId);
    state.selectedScriptId = null;
    await saveRules("脚本已删除");
    selectScript(null);
  });

  $("btnInsertResTpl").addEventListener("click", () => {
    $("scType").value = "http-response";
    $("scCode").value = `try {\n  let obj = JSON.parse($response.body);\n  obj.patched_by = "RocketProxy";\n  console.log("已修改:", $request.url);\n  $done({ body: JSON.stringify(obj, null, 2) });\n} catch (e) {\n  console.error(e.message);\n  $done({});\n}`;
  });

  $("btnInsertMockTpl").addEventListener("click", () => {
    $("scType").value = "http-request";
    $("scCode").value = `// 拦截请求并直接返回本地 Mock 响应\n$done({\n  response: {\n    status: 200,\n    headers: { "Content-Type": "application/json; charset=utf-8" },\n    body: JSON.stringify({ ok: true, mocked: true, url: $request.url })\n  }\n});`;
  });

  $("btnRunSandbox").addEventListener("click", async () => {
    try {
      const res = await api("/api/test-rule", {
        method: "POST",
        body: JSON.stringify({
          url: "https://example.com/test",
          scriptType: $("scType").value,
          scriptCode: $("scCode").value,
          body: $("sandboxInput").value,
          useCurrent: false,
        }),
      });
      const out = [];
      if (res.logs && res.logs.length) out.push("=== Console Logs ===\n" + res.logs.join("\n"));
      if (res.shortCircuit) {
        out.push(`=== Short-Circuit Response (${res.shortCircuit.statusCode}) ===\n` + res.shortCircuit.body);
      } else {
        out.push(`=== Result Body (modified: ${res.modified}) ===\n` + res.resultBody);
      }
      $("sandboxOutput").textContent = out.join("\n\n");
    } catch (err) {
      $("sandboxOutput").textContent = "测试失败: " + err.message;
    }
  });

  // ---- MitM & CA ----
  $("btnSaveMitM").addEventListener("click", async () => {
    const raw = $("mitmHostnames").value;
    const hosts = raw
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
    state.rules.mitm.hostnames = hosts;
    await saveRules("MitM 域名列表已更新");
  });

  $("btnRegenCA").addEventListener("click", async () => {
    if (!confirm("重新生成 CA 后，所有已安装旧证书的设备都需要重新安装并信任新证书。确认继续？")) return;
    await api("/api/ca/regenerate", { method: "POST" });
    await loadStatus();
    showToast("已重新生成本地 Root CA");
  });

  // ---- .conf Import / Export ----
  async function loadCurrentConf() {
    $("confEditor").value = await api("/api/rules/export-conf");
  }
  $("btnLoadCurrentConf").addEventListener("click", loadCurrentConf);
  $("btnImportMerge").addEventListener("click", async () => {
    await api("/api/rules/import-conf", {
      method: "POST",
      body: JSON.stringify({ conf: $("confEditor").value, mode: "merge" }),
    });
    await loadRules();
    showToast("已合并导入 .conf 规则");
  });
  $("btnImportReplace").addEventListener("click", async () => {
    if (!confirm("覆盖导入将替换当前全部规则，确认继续？")) return;
    await api("/api/rules/import-conf", {
      method: "POST",
      body: JSON.stringify({ conf: $("confEditor").value, mode: "replace" }),
    });
    await loadRules();
    showToast("已覆盖导入 .conf 规则");
  });

  // ---- Init ----
  (async function init() {
    await Promise.all([loadStatus(), loadRules(), loadTraffic()]);
    connectSSE();
    if (state.rules.scripts && state.rules.scripts.length > 0) {
      selectScript(state.rules.scripts[0].id);
    }
  })();
})();
