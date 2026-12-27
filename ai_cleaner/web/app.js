(() => {
  "use strict";

  const CSRF = document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") || "";

  const APP_COLORS = {
    codex: "#2563eb",
    antigravity: "#7c3aed",
    dsh: "#0891b2",
    related: "#64748b",
  };
  const APP_LABELS = {
    codex: "ChatGPT / Codex",
    antigravity: "Antigravity",
    dsh: "DeepSeek Harness",
    related: "关联 / C·D 盘",
  };
  const APP_MONOGRAM = {
    codex: "CX",
    antigravity: "AG",
    dsh: "DS",
    related: "SYS",
  };

  const TAB_NOTICES = {
    safe: { cls: "safe", text: "安全级：仅含自动重建缓存、空日期目录、更新器/MSIX 安装包残留与超期日志，不触碰对话与交付物，可一键勾选。" },
    review: { cls: "review", text: "谨慎审查级：含过程性文件（scratch / work）、临时脚本与旧版本残留，默认绝不勾选。请先点击「浏览 / 预览」确认后再手动勾选。" },
    protected: { cls: "protected", text: "保护提示级：仅作容量提醒（如含 transcript.jsonl 的 logs 目录），已整目录加锁禁止删除，只支持展开只读查看。" },
    all: { cls: "", text: "展示全部等级扫描结果。使用上方三个分类 Tab 可更直观地分开处理。" },
  };

  const state = {
    view: "dashboard",
    scan: null,
    config: null,
    disks: [],
    selectedPaths: new Set(),
    filters: { app: "all", risk: "safe", tag: "all", q: "", sort: "size_desc" },
    explorer: { path: "", parent: "", filter: "all", hidden: true, q: "" },
    dateData: null,
    dateFilter: { risk: "all", q: "" },
    pendingCleanPaths: [],
    pendingCleanMode: "recycle",
    activeDockJobId: null,
    activeModalJobId: null,
    previewPath: "",
    dismissTimer: null,
    quarantineErrors: {},
    focusedBatchDir: "",
    busyBatchKeys: new Set(),
  };

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtSize(n) {
    if (n === null || n === undefined) return "—";
    let v = Number(n);
    if (!Number.isFinite(v) || v < 0) return "—";
    for (const u of ["B", "KB", "MB", "GB", "TB"]) {
      if (v < 1024 || u === "TB") return u === "B" ? `${Math.round(v)} B` : `${v.toFixed(2)} ${u}`;
      v /= 1024;
    }
    return `${n} B`;
  }

  function toast(msg, kind = "") {
    const host = document.getElementById("toastHost");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    host.appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  async function apiGet(url) {
    const res = await fetch(url, { headers: { "X-Cleaner-Token": CSRF } });
    if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
    return res.json();
  }

  async function apiPost(url, body = {}) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Cleaner-Token": CSRF },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function riskBadge(risk) {
    if (risk === "safe") return '<span class="badge safe">安全</span>';
    if (risk === "review") return '<span class="badge review">审查</span>';
    return '<span class="badge protected">保护</span>';
  }

  function sleep(ms) {
    return new Promise((r) => setTimeout(r, ms));
  }

  // 通用后台任务轮询（驱动全局 Dock 进度条）
  async function runDockJob(startUrl, body, onDone) {
    if (state.dismissTimer) {
      clearTimeout(state.dismissTimer);
      state.dismissTimer = null;
    }
    const { job_id } = await apiPost(startUrl, body);
    state.activeDockJobId = job_id;
    const dock = document.getElementById("jobDock");
    dock.classList.remove("hidden");
    document.getElementById("btnCancelJob").classList.remove("hidden");
    document.getElementById("btnDismissJob").classList.add("hidden");

    while (true) {
      const info = await apiGet(`/api/jobs/${encodeURIComponent(job_id)}`);
      renderDockJob(info);
      if (info.status !== "running") {
        state.activeDockJobId = null;
        document.getElementById("btnCancelJob").classList.add("hidden");
        document.getElementById("btnDismissJob").classList.remove("hidden");
        if (info.status === "done") {
          await onDone(info.result, info);
          state.dismissTimer = setTimeout(() => {
            if (!state.activeDockJobId) dock.classList.add("hidden");
          }, 4200);
        } else if (info.status === "cancelled") {
          toast("任务已在安全检查点停止。", "warn");
        } else {
          toast(`任务出错：${info.error || "未知错误"}`, "err");
        }
        return info;
      }
      await sleep(180);
    }
  }

  function renderDockJob(j) {
    document.getElementById("jobTitle").textContent = j.title || "执行中";
    document.getElementById("jobPhase").textContent = j.phase || "";
    document.getElementById("jobPct").textContent = `${Number(j.percent || 0).toFixed(0)}%`;
    document.getElementById("jobElapsed").textContent = `${Number(j.elapsed_sec || 0).toFixed(1)}s`;
    const dot = document.getElementById("jobStateDot");
    dot.className = `job-state-dot ${j.status}`;
    const fill = document.getElementById("jobProgressFill");
    fill.style.width = `${Math.max(2, Number(j.percent || 0))}%`;
    fill.className = `progress-fill ${j.status === "running" ? "striped" : j.status}`;

    const stepsEl = document.getElementById("jobSteps");
    const steps = j.steps || [];
    stepsEl.innerHTML = steps.map((s, idx) => {
      let cls = "";
      let prefix = `${idx + 1}. `;
      if (j.status === "done" || idx < j.step_index) {
        cls = "done";
        prefix = "✓ ";
      } else if (j.status === "running" && idx === j.step_index) {
        cls = "active";
        prefix = "● ";
      }
      return `<span class="step-pill ${cls}">${prefix}${esc(s)}</span>`;
    }).join("");

    const c = j.counters || {};
    const extra = [];
    if (typeof c.found_items === "number") extra.push(`已发现 ${c.found_items} 项`);
    if (typeof c.found_dates === "number") extra.push(`已索引 ${c.found_dates} 项`);
    document.getElementById("jobCurrent").textContent =
      [j.current_item || "", extra.join(" · ")].filter(Boolean).join("   |   ");
  }

  // 视图切换
  const VIEW_META = {
    dashboard: ["工作台", "覆盖 ChatGPT 桌面端、Antigravity 与 DeepSeek Harness 的保守清理与文件检视"],
    cleaner: ["清理审查", "按安全等级分层处理：安全可清与谨慎审查分开展示，默认绝不勾选审查项"],
    explorer: ["目录浏览器", "通过面包屑快速穿梭 C / D 盘与三款软件全部相关文件夹，支持只读预览"],
    dates: ["日期文件", "带进度条聚合索引所有以日期命名的文件夹、日志与任务目录"],
    quarantine: ["隔离区与日志", "Clean-Q 安全隔离区支持带进度条的一键还原，每次清理均留有复查审计日志"],
    settings: ["规则与设置", "调整保守保留天数、默认清理方式、自定义目录与查看硬保护红线"],
  };

  function switchView(name) {
    state.view = name;
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
    document.querySelectorAll(".view").forEach((s) => s.classList.toggle("active", s.id === `view-${name}`));
    const [t, sub] = VIEW_META[name] || ["", ""];
    document.getElementById("pageTitle").textContent = t;
    document.getElementById("pageSub").textContent = sub;

    if (name === "dates" && !state.dateData) startDateIndexJob();
    if (name === "quarantine") loadQuarantineAndLogs();
    if (name === "explorer" && !state.explorer.path && state.scan?.roots?.length) {
      openExplorerDir(state.scan.roots[0].path);
    }
  }

  // 初始化
  async function init() {
    bindEvents();
    if (localStorage.getItem("cleanq_theme") === "dark" || localStorage.getItem("aicleaner_v2_theme") === "dark") {
      document.body.classList.add("dark");
    }
    try {
      const info = await apiGet("/api/info");
      state.config = info.config;
      state.disks = info.disks || [];
      applyConfigToUI();
      renderDisks();
      await startScanJob(true);
    } catch (e) {
      toast(`初始化失败：${e.message}`, "err");
    }
  }

  function applyConfigToUI() {
    const c = state.config;
    if (!c) return;
    document.getElementById("cfgRetentionDays").value = String(c.retention_days ?? 7);
    document.getElementById("cfgDeleteMode").value = c.delete_mode || "recycle";
    document.getElementById("quickDeleteMode").value = c.delete_mode || "recycle";
    document.getElementById("cfgFallback").checked = Boolean(c.quarantine_fallback);
    document.getElementById("cfgOptionalRelated").checked = Boolean(c.include_optional_related);
    renderExtraRoots();
  }

  function renderExtraRoots() {
    const wrap = document.getElementById("extraRootsTags");
    wrap.innerHTML = (state.config?.extra_roots || []).map((r, i) =>
      `<span class="extra-tag">${esc(r)} <button data-remove-root="${i}" title="移除">×</button></span>`
    ).join("");
  }

  function renderDisks() {
    const el = document.getElementById("diskList");
    if (!state.disks.length) {
      el.innerHTML = '<div class="field-hint">未能读取磁盘空间。</div>';
      return;
    }
    el.innerHTML = state.disks.map((d) => {
      const pct = d.total_bytes ? Math.round((d.used_bytes / d.total_bytes) * 100) : 0;
      return `
        <div>
          <div class="disk-top">
            <strong>${esc(d.drive)} 盘</strong>
            <span>已用 ${fmtSize(d.used_bytes)} / ${fmtSize(d.total_bytes)}（剩余 ${fmtSize(d.free_bytes)} · ${pct}%）</span>
          </div>
          <div class="disk-track"><div class="disk-fill ${pct >= 85 ? "warn" : ""}" style="width:${pct}%"></div></div>
        </div>
      `;
    }).join("");
  }

  async function startScanJob(silent = false) {
    const btn = document.getElementById("btnRescan");
    const heroBtn = document.getElementById("btnHeroScan");
    btn.disabled = true;
    heroBtn.disabled = true;
    document.getElementById("scanBtnText").textContent = "扫描中…";
    try {
      await runDockJob("/api/jobs/scan", {}, async (data) => {
        state.scan = data;
        const valid = new Set((data.items || []).filter((i) => i.risk !== "protected").map((i) => i.path));
        state.selectedPaths = new Set([...state.selectedPaths].filter((p) => valid.has(p)));
        document.getElementById("scanTimeLabel").textContent = `最近扫描：${data.scanned_at}`;
        renderDashboard();
        renderRootsTree();
        updateCleanerTabMeta();
        renderCleanerTable();
        updateSelectionBar();
        if (!silent) toast("只读扫描已完成", "ok");
      });
    } catch (e) {
      toast(`启动扫描失败：${e.message}`, "err");
    } finally {
      btn.disabled = false;
      heroBtn.disabled = false;
      document.getElementById("scanBtnText").textContent = "重新扫描";
    }
  }

  function renderDashboard() {
    const d = state.scan;
    if (!d) return;
    const s = d.stats;

    document.getElementById("heroHeadline").textContent =
      `发现 ${fmtSize(s.safe_bytes)} 安全可清 · ${fmtSize(s.review_bytes)} 待人工审查`;
    document.getElementById("heroDesc").textContent =
      `共识别 ${s.total_items} 个项目（其中 ${s.empty_dir_count} 个空目录、${s.script_count} 个过程脚本、${s.date_named_count} 个日期命名项）。所有对话记录与最终交付文件已硬编码加锁。`;
    document.getElementById("flowStep1").className = "flow-pill done";
    document.getElementById("flowStep2").className = "flow-pill active";
    document.getElementById("btnHeroGoSafe").classList.remove("hidden");

    document.getElementById("kpiSafeSize").textContent = fmtSize(s.safe_bytes);
    document.getElementById("kpiSafeMeta").textContent = `${s.safe_count} 项（推荐 ${s.recommended_count} 项 · ${fmtSize(s.recommended_bytes)}）`;
    document.getElementById("kpiReviewSize").textContent = fmtSize(s.review_bytes);
    document.getElementById("kpiReviewMeta").textContent = `${s.review_count} 项 · 默认绝不勾选`;
    document.getElementById("kpiDateCount").textContent = `${s.date_named_count} / ${s.script_count}`;
    document.getElementById("kpiDateMeta").textContent = `日期命名 ${s.date_named_count} · 过程脚本 ${s.script_count} · 空目录 ${s.empty_dir_count}`;
    document.getElementById("kpiProtCount").textContent = `${s.protected_notice_count}`;
    document.getElementById("navSafeBadge").textContent = String(s.safe_count);

    const rel = s.by_app.related;
    document.getElementById("relatedSummaryChip").textContent =
      rel ? `关联工具：${rel.item_count} 项 (${fmtSize(rel.total_reclaimable_bytes)})` : "关联工具：0 项";

    const mainApps = ["codex", "antigravity", "dsh"];
    document.getElementById("appCards").innerHTML = mainApps.map((k) => {
      const info = s.by_app[k];
      const tot = info.total_reclaimable_bytes || 0;
      const safePct = tot ? (info.safe_bytes / tot) * 100 : 0;
      const revPct = tot ? (info.review_bytes / tot) * 100 : 0;
      return `
        <div class="sw-card">
          <div class="sw-head">
            <div class="sw-title-wrap">
              <div class="sw-icon ${k}">${APP_MONOGRAM[k]}</div>
              <div class="sw-name">${esc(APP_LABELS[k])}</div>
            </div>
            <span class="sw-status ${info.running ? "running" : ""}">
              <span class="sdot"></span>${info.running ? "运行中" : "未运行"}
            </span>
          </div>
          <div class="sw-size">${fmtSize(tot)}</div>
          <div class="sw-mini-bar">
            <div class="sw-mini-safe" style="width:${safePct.toFixed(1)}%"></div>
            <div class="sw-mini-rev" style="width:${revPct.toFixed(1)}%"></div>
          </div>
          <div class="sw-stats">
            <span>安全 ${fmtSize(info.safe_bytes)} (${info.safe_count})</span>
            <span>审查 ${fmtSize(info.review_bytes)} (${info.review_count})</span>
          </div>
          <div class="sw-actions">
            <button class="btn btn-outline btn-xs" data-jump-app="${k}">查看清理项</button>
            <button class="btn btn-outline btn-xs" data-jump-app-dir="${k}">浏览目录</button>
          </div>
        </div>
      `;
    }).join("");

    const allKeys = ["codex", "antigravity", "dsh", "related"];
    const total = allKeys.reduce((a, k) => a + (s.by_app[k]?.total_reclaimable_bytes || 0), 0);
    document.getElementById("distTotalText").textContent = `合计 ${fmtSize(total)}`;
    document.getElementById("distBar").innerHTML = total <= 0 ? "" : allKeys.map((k) => {
      const val = s.by_app[k]?.total_reclaimable_bytes || 0;
      const pct = (val / total) * 100;
      if (pct < 0.4) return "";
      return `<div class="dist-seg" style="width:${pct.toFixed(2)}%;background:${APP_COLORS[k]}" title="${esc(APP_LABELS[k])}: ${fmtSize(val)}"></div>`;
    }).join("");
    document.getElementById("distLegend").innerHTML = allKeys.map((k) => {
      const val = s.by_app[k]?.total_reclaimable_bytes || 0;
      const pct = total ? ((val / total) * 100).toFixed(1) : "0.0";
      return `<span class="legend-item"><span class="legend-dot" style="background:${APP_COLORS[k]}"></span>${esc(APP_LABELS[k])} ${fmtSize(val)} (${pct}%)</span>`;
    }).join("");
  }

  // 清理审查三段式 Tabs
  function updateCleanerTabMeta() {
    const s = state.scan?.stats;
    if (!s) return;
    document.getElementById("tabSafeMeta").textContent = `${s.safe_count} · ${fmtSize(s.safe_bytes)}`;
    document.getElementById("tabReviewMeta").textContent = `${s.review_count} · ${fmtSize(s.review_bytes)}`;
    document.getElementById("tabProtMeta").textContent = `${s.protected_notice_count}`;
    document.getElementById("tabAllMeta").textContent = `${s.total_items}`;
    const notice = TAB_NOTICES[state.filters.risk] || TAB_NOTICES.all;
    const bar = document.getElementById("tabNoticeBar");
    bar.className = `tab-notice ${notice.cls}`;
    bar.textContent = notice.text;
  }

  function getFilteredItems() {
    if (!state.scan) return [];
    const f = state.filters;
    const q = f.q.trim().toLowerCase();
    let list = state.scan.items.filter((it) => {
      if (f.risk !== "all" && it.risk !== f.risk) return false;
      if (f.app !== "all" && it.app !== f.app) return false;
      if (f.tag !== "all") {
        if (f.tag === "cache" && it.category !== "网页/GPU缓存" && it.category !== "大型缓存") return false;
        if (f.tag === "updater" && it.category !== "安装包/更新残留") return false;
        if (f.tag === "process" && it.category !== "过程性文件") return false;
        if (f.tag === "script" && !it.is_script && it.category !== "过程脚本") return false;
        if (f.tag === "date" && !it.is_date_named) return false;
        if (f.tag === "hidden" && !it.is_hidden) return false;
        if (f.tag === "empty" && !it.is_empty) return false;
      }
      if (q) {
        const hay = `${it.title} ${it.path} ${it.session_title} ${it.category} ${it.reason}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    const ord = { safe: 0, review: 1, protected: 2 };
    list = list.slice().sort((a, b) => {
      if (f.sort === "risk_size") return (ord[a.risk] - ord[b.risk]) || ((b.size_bytes || 0) - (a.size_bytes || 0));
      if (f.sort === "mtime_asc") return (a.mtime || 0) - (b.mtime || 0);
      if (f.sort === "mtime_desc") return (b.mtime || 0) - (a.mtime || 0);
      return (b.size_bytes || 0) - (a.size_bytes || 0);
    });
    return list;
  }

  function renderCleanerTable() {
    updateCleanerTabMeta();
    const body = document.getElementById("cleanerTableBody");
    const list = getFilteredItems();
    document.getElementById("cleanerListCount").textContent = `当前筛选显示 ${list.length} 项`;
    if (!list.length) {
      body.innerHTML = '<tr><td colspan="7" class="empty-cell">当前分类或筛选条件下没有匹配项。</td></tr>';
      syncSelectAllCheckbox(list);
      return;
    }
    body.innerHTML = list.map((it) => {
      const isSel = state.selectedPaths.has(it.path);
      const disabled = it.risk === "protected" ? "disabled" : "";
      const trCls = `${it.risk === "protected" ? "is-protected" : ""} ${isSel ? "selected" : ""}`;
      const tags = (it.tags || []).map((t) => `<span class="badge tag">${esc(t)}</span>`).join(" ");
      const warns = (it.warnings || []).map((w) => `<div class="row-warn">提示：${esc(w)}</div>`).join("");
      const primaryOp = !it.is_dir
        ? `<button class="btn btn-outline btn-xs" data-preview="${esc(it.path)}">预览</button>`
        : `<button class="btn btn-outline btn-xs" data-browse="${esc(it.path)}">浏览</button>`;
      return `
        <tr class="${trCls}">
          <td><input type="checkbox" class="row-chk" data-path="${esc(it.path)}" ${isSel ? "checked" : ""} ${disabled} /></td>
          <td>
            <div class="row-title">${riskBadge(it.risk)} <span>${esc(it.title)}</span> ${tags}</div>
            <div class="row-path">${esc(it.path)}</div>
            <div class="row-desc">${esc(it.reason)}</div>
            ${warns}
          </td>
          <td>
            <div style="font-weight:600;font-size:12px;">${esc(APP_LABELS[it.app] || it.app)}</div>
            <div class="field-hint" style="margin-top:3px;">${esc(it.category)}</div>
          </td>
          <td class="num-cell"><strong>${fmtSize(it.size_bytes)}</strong></td>
          <td class="num-cell">${it.file_count}</td>
          <td style="white-space:nowrap;font-size:12px;color:var(--text-muted);">${esc(it.mtime_str || "—")}</td>
          <td>
            <div class="row-ops">
              ${primaryOp}
              <button class="btn btn-outline btn-xs" data-reveal="${esc(it.path)}">定位</button>
            </div>
          </td>
        </tr>
      `;
    }).join("");
    syncSelectAllCheckbox(list);
  }

  function syncSelectAllCheckbox(list = null) {
    const master = document.getElementById("chkSelectAllVisible");
    const btnAll = document.getElementById("btnSelectAllVisible");
    const curList = list || getFilteredItems();
    const selectable = curList.filter((it) => it.risk !== "protected");
    if (!selectable.length) {
      master.checked = false;
      master.indeterminate = false;
      master.disabled = true;
      btnAll.disabled = true;
      btnAll.textContent = "全选当前列表";
      return;
    }
    master.disabled = false;
    btnAll.disabled = false;
    const selectedCount = selectable.filter((it) => state.selectedPaths.has(it.path)).length;
    if (selectedCount === 0) {
      master.checked = false;
      master.indeterminate = false;
      btnAll.textContent = `全选当前列表 (${selectable.length})`;
    } else if (selectedCount === selectable.length) {
      master.checked = true;
      master.indeterminate = false;
      btnAll.textContent = "取消全选当前列表";
    } else {
      master.checked = false;
      master.indeterminate = true;
      btnAll.textContent = `全选当前列表 (${selectable.length})`;
    }
  }

  function toggleSelectAllVisible(forceSelect = null) {
    const selectable = getFilteredItems().filter((it) => it.risk !== "protected");
    if (!selectable.length) return;
    const allSelected = selectable.every((it) => state.selectedPaths.has(it.path));
    const shouldSelect = forceSelect !== null ? forceSelect : !allSelected;

    if (shouldSelect) {
      const reviewItems = selectable.filter((it) => it.risk === "review" && !state.selectedPaths.has(it.path));
      if (reviewItems.length > 0) {
        const ok = confirm(
          `当前列表包含 ${reviewItems.length} 项【谨慎审查】项目（如过程性文件、脚本或旧版本残留）。\n\n确定全选吗？（受保护项仍会自动跳过，执行清理前仍会有二次确认。）`
        );
        if (!ok) {
          syncSelectAllCheckbox();
          return;
        }
      }
      for (const it of selectable) state.selectedPaths.add(it.path);
      toast(`已全选当前列表中的 ${selectable.length} 项非保护项`, reviewItems.length ? "warn" : "ok");
    } else {
      for (const it of selectable) state.selectedPaths.delete(it.path);
      toast("已取消勾选当前列表", "ok");
    }
    renderCleanerTable();
    updateSelectionBar();
  }

  function updateSelectionBar() {
    const map = new Map((state.scan?.items || []).map((i) => [i.path, i]));
    let cnt = 0;
    let total = 0;
    let hasReview = false;
    const chosen = [...state.selectedPaths].sort((a, b) => a.length - b.length);
    const kept = [];
    for (const p of chosen) {
      const it = map.get(p);
      if (!it || it.risk === "protected") continue;
      cnt += 1;
      if (it.risk === "review") hasReview = true;
      const pl = p.toLowerCase();
      if (!kept.some((k) => pl.startsWith(k + "\\"))) {
        kept.push(pl);
        total += it.size_bytes || 0;
      }
    }
    document.getElementById("selCount").textContent = String(cnt);
    document.getElementById("selSize").textContent = fmtSize(total);
    document.getElementById("selReviewWarn").classList.toggle("hidden", !hasReview);
    const openBtn = document.getElementById("btnOpenCleanConfirm");
    openBtn.disabled = cnt === 0;
    syncQuickModeButtonStyle();
  }

  function syncQuickModeButtonStyle() {
    const mode = document.getElementById("quickDeleteMode").value;
    const openBtn = document.getElementById("btnOpenCleanConfirm");
    if (mode === "permanent") {
      openBtn.className = "btn btn-danger-solid";
      openBtn.textContent = "永久删除（需二次确认）…";
    } else {
      openBtn.className = "btn btn-primary";
      openBtn.textContent = "校验并清理…";
    }
  }

  // 目录浏览器 + 面包屑
  function renderRootsTree() {
    const tree = document.getElementById("rootsTree");
    const roots = state.scan?.roots || [];
    const groups = [
      ["codex", "ChatGPT 桌面端 (Codex)"],
      ["antigravity", "反重力桌面端 (Antigravity)"],
      ["dsh", "DeepSeek Harness (DSH)"],
      ["related", "C / D 盘与关联目录"],
    ];
    tree.innerHTML = groups.map(([key, title]) => {
      const items = roots.filter((r) => r.app === key);
      if (!items.length) return "";
      const btns = items.map((r) => {
        const active = state.explorer.path.toLowerCase() === r.path.toLowerCase() ? "active" : "";
        return `
          <button class="root-btn ${active}" data-root-path="${esc(r.path)}" title="${esc(r.note)}">
            <span class="root-btn-name">${esc(r.label)}</span>
            <span class="root-btn-path">${esc(r.path)}</span>
          </button>
        `;
      }).join("");
      return `<div><div class="root-group-title">${esc(title)}</div>${btns}</div>`;
    }).join("");
  }

  function renderBreadcrumbs(crumbs) {
    const bar = document.getElementById("breadcrumbBar");
    if (!crumbs || !crumbs.length) {
      bar.innerHTML = '<span class="crumb-btn last">—</span>';
      return;
    }
    bar.innerHTML = crumbs.map((c, i) => {
      const last = i === crumbs.length - 1;
      const sep = i === 0 ? "" : '<span class="crumb-sep">›</span>';
      return `${sep}<button class="crumb-btn ${last ? "last" : ""}" data-enter-dir="${esc(c.path)}">${esc(c.label)}</button>`;
    }).join("");
    bar.scrollLeft = bar.scrollWidth;
  }

  async function openExplorerDir(path) {
    state.explorer.path = path;
    document.getElementById("explorerPathInput").value = path;
    renderRootsTree();
    const status = document.getElementById("explorerStatus");
    const body = document.getElementById("explorerTableBody");
    status.textContent = "正在读取目录…";
    try {
      const qs = new URLSearchParams({
        path,
        hidden: state.explorer.hidden ? "1" : "0",
        sizes: "1",
        filter: state.explorer.filter,
        q: state.explorer.q,
      });
      const data = await apiGet(`/api/explore?${qs.toString()}`);
      renderBreadcrumbs(data.breadcrumbs || []);
      if (data.error) {
        status.textContent = data.error;
        body.innerHTML = `<tr><td colspan="6" class="empty-cell">${esc(data.error)}</td></tr>`;
        return;
      }
      state.explorer.parent = data.parent || "";
      document.getElementById("btnExplorerUp").disabled = !state.explorer.parent;
      status.textContent = `共 ${data.total_children} 项，显示 ${data.returned} 项${data.truncated ? "（已截断）" : ""} · 当前分级说明：${data.risk_reason}`;
      if (!data.entries.length) {
        body.innerHTML = '<tr><td colspan="6" class="empty-cell">此目录（或当前筛选下）没有条目。</td></tr>';
        return;
      }
      body.innerHTML = data.entries.map((e) => {
        const icon = e.is_dir ? "📁" : "📄";
        const nameEl = e.is_dir
          ? `<button class="dir-link" data-enter-dir="${esc(e.path)}">${icon} ${esc(e.name)}</button>`
          : `<span>${icon} ${esc(e.name)}</span>`;
        const tags = (e.tags || []).map((t) => `<span class="badge ${t === "敏感" ? "warn-tag" : "tag"}">${esc(t)}</span>`).join(" ");
        const sess = e.session_title ? `<div class="row-desc">关联会话：${esc(e.session_title)}</div>` : "";
        const ops = [];
        if (!e.is_dir) ops.push(`<button class="btn btn-outline btn-xs" data-preview="${esc(e.path)}">预览</button>`);
        ops.push(`<button class="btn btn-outline btn-xs" data-reveal="${esc(e.path)}">定位</button>`);
        if (e.risk !== "protected" && !e.is_reparse) {
          ops.push(`<button class="btn btn-danger btn-xs" data-single-clean="${esc(e.path)}">清理</button>`);
        }
        return `
          <tr>
            <td>
              <div class="row-title">${nameEl} ${tags}</div>
              ${sess}
              <div class="row-desc">${esc(e.risk_reason)}</div>
            </td>
            <td>${riskBadge(e.risk)}</td>
            <td class="num-cell">${fmtSize(e.size_bytes)}</td>
            <td class="num-cell">${e.file_count === null ? "—" : e.file_count}</td>
            <td style="white-space:nowrap;font-size:12px;color:var(--text-muted);">${esc(e.mtime_str || "—")}</td>
            <td><div class="row-ops">${ops.join("")}</div></td>
          </tr>
        `;
      }).join("");
    } catch (e) {
      status.textContent = `加载失败：${e.message}`;
    }
  }

  // 日期文件聚合（带实时进度条！）
  async function startDateIndexJob() {
    const body = document.getElementById("dateTableBody");
    body.innerHTML = '<tr><td colspan="7" class="empty-cell">正在索引（请查看顶部实时进度条）…</td></tr>';
    try {
      await runDockJob("/api/jobs/dates", {}, async (data) => {
        state.dateData = data;
        document.getElementById("navDateBadge").textContent = String(data.count);
        document.getElementById("dateKpiTotal").textContent = String(data.count);
        document.getElementById("dateKpiEmpty").textContent = String(data.empty_count);
        document.getElementById("dateKpiSafe").textContent = String(data.safe_count);
        document.getElementById("dateKpiProt").textContent = String(data.protected_count);
        renderDateFiles();
        toast(`日期文件索引完成：共 ${data.count} 项`, "ok");
      });
    } catch (e) {
      body.innerHTML = `<tr><td colspan="7" class="empty-cell">${esc(e.message)}</td></tr>`;
    }
  }

  function renderDateFiles() {
    const body = document.getElementById("dateTableBody");
    const entries = state.dateData?.entries || [];
    const q = state.dateFilter.q.trim().toLowerCase();
    const list = entries.filter((e) => {
      if (state.dateFilter.risk !== "all" && e.risk !== state.dateFilter.risk) return false;
      if (q && !`${e.name} ${e.path} ${e.session_title}`.toLowerCase().includes(q)) return false;
      return true;
    });
    if (!list.length) {
      body.innerHTML = '<tr><td colspan="7" class="empty-cell">没有匹配的日期命名文件或目录。</td></tr>';
      return;
    }
    body.innerHTML = list.map((e) => {
      const tags = (e.tags || []).map((t) => `<span class="badge tag">${esc(t)}</span>`).join(" ");
      const ops = [];
      if (e.is_dir) ops.push(`<button class="btn btn-outline btn-xs" data-browse="${esc(e.path)}">浏览</button>`);
      else ops.push(`<button class="btn btn-outline btn-xs" data-preview="${esc(e.path)}">预览</button>`);
      ops.push(`<button class="btn btn-outline btn-xs" data-reveal="${esc(e.path)}">定位</button>`);
      if (e.risk !== "protected") ops.push(`<button class="btn btn-danger btn-xs" data-single-clean="${esc(e.path)}">清理</button>`);
      return `
        <tr class="${e.risk === "protected" ? "is-protected" : ""}">
          <td>${riskBadge(e.risk)}</td>
          <td>
            <div class="row-title">${e.is_dir ? "📁" : "📄"} ${esc(e.name)} ${tags}</div>
            <div class="row-path">${esc(e.path)}</div>
            <div class="row-desc">${esc(e.risk_reason)}</div>
          </td>
          <td>${esc(APP_LABELS[e.app] || e.app)}</td>
          <td class="num-cell">${fmtSize(e.size_bytes)}</td>
          <td class="num-cell">${e.file_count === null ? "—" : e.file_count}</td>
          <td style="white-space:nowrap;font-size:12px;color:var(--text-muted);">${esc(e.mtime_str || "—")}</td>
          <td><div class="row-ops">${ops.join("")}</div></td>
        </tr>
      `;
    }).join("");
  }

  // 隔离区与审计日志
  async function loadQuarantineAndLogs() {
    const qEl = document.getElementById("quarantineList");
    const lEl = document.getElementById("logsList");
    const rootsEl = document.getElementById("quarantineRootBtns");
    try {
      const [qData, lData] = await Promise.all([apiGet("/api/quarantine"), apiGet("/api/logs")]);
      const roots = qData.roots || [];
      rootsEl.innerHTML = roots.map((r) =>
        `<button class="btn btn-outline btn-xs" data-reveal="${esc(r.path)}" title="${esc(r.path)}" ${r.exists ? "" : "disabled"}>打开 ${esc(r.drive)} 隔离区</button>`
      ).join("");

      const batches = qData.batches || [];
      if (!batches.length) {
        qEl.innerHTML = '<div class="field-hint">Clean-Q 安全隔离区目前为空（若使用 Windows 回收站清理，可在桌面回收站恢复）。</div>';
        state.focusedBatchDir = "";
      } else {
        if (!state.focusedBatchDir || !batches.some((b) => b.batch_dir === state.focusedBatchDir)) {
          state.focusedBatchDir = batches[0].batch_dir || "";
        }
        qEl.innerHTML = batches.map((b) => {
          const bkey = `${b.drive}|${b.batch_id}`;
          const isBusy = state.busyBatchKeys.has(bkey);
          const isFocused = state.focusedBatchDir === b.batch_dir;
          const errInfo = state.quarantineErrors[bkey];
          const statusTag = b.all_restored
            ? '<span class="badge safe">已全部还原</span>'
            : (b.is_orphan_empty ? '<span class="badge neutral">无待还原文件（残留记录）</span>' : `<span class="badge neutral">${esc(b.drive)} 盘</span>`);
          const purgeLabel = isBusy ? "清空中…" : (b.active_count === 0 ? "移除记录" : "彻底清空");
          const errHtml = errInfo ? `
            <div class="batch-error-box">
              <div class="batch-error-head">
                <span>彻底清空未能完成：已删除 ${errInfo.deleted_files || 0} 个文件，仍有 ${errInfo.failed_count || errInfo.errors.length} 处失败</span>
                <div class="row-ops">
                  <button class="btn btn-outline btn-xs" data-reveal="${esc(b.batch_dir)}">在资源管理器显示</button>
                  <button class="btn btn-outline btn-xs" data-dismiss-qerr="${esc(bkey)}">收起</button>
                </div>
              </div>
              <ul class="batch-error-list">
                ${(errInfo.errors || []).slice(0, 8).map((msg) => `<li>${esc(msg)}</li>`).join("")}
              </ul>
            </div>
          ` : "";

          return `
            <div class="batch-card ${isFocused ? "focused" : ""}" data-batch-dir-card="${esc(b.batch_dir)}">
              <div class="batch-head">
                <div style="min-width:0;flex:1;">
                  <div class="batch-title">批次 ${esc(b.batch_id)} ${statusTag}</div>
                  <div class="batch-meta">
                    ${b.created_at ? `创建时间 ${esc(b.created_at)} · ` : ""}待还原 ${b.active_count} 项（${fmtSize(b.total_bytes)}）
                  </div>
                  <div class="row-path">${esc(b.batch_dir)}</div>
                </div>
                <div class="row-ops">
                  <button class="btn btn-outline btn-sm" data-reveal="${esc(b.batch_dir)}" title="快捷键 Ctrl+E">在资源管理器显示</button>
                  <button class="btn btn-outline btn-sm" data-restore-batch="${esc(b.batch_id)}" ${(b.active_count === 0 || isBusy) ? "disabled" : ""}>整批还原</button>
                  <button class="btn btn-danger btn-sm" data-purge-batch="${esc(b.batch_id)}" data-purge-dir="${esc(b.batch_dir)}" data-purge-key="${esc(bkey)}" ${isBusy ? "disabled" : ""}>${purgeLabel}</button>
                </div>
              </div>
              ${errHtml}
              <div class="batch-entries">
                ${(b.entries || []).slice(0, 120).map((en) => `
                  <div class="batch-entry">
                    <div style="min-width:0;flex:1;">
                      <div><strong>${esc(en.title)}</strong> · ${fmtSize(en.size_bytes)} ${en.restored ? '<span class="badge safe">已还原</span>' : ""}</div>
                      <div class="row-path">原位置：${esc(en.original_path)}</div>
                    </div>
                    <div class="row-ops">
                      ${en.restored ? "" : `<button class="btn btn-outline btn-xs" data-reveal="${esc(en.quarantine_path)}" title="在隔离区中定位此项">定位</button>`}
                      ${en.restored ? "" : `<button class="btn btn-outline btn-xs" data-restore-item="${esc(b.batch_id)}" data-restore-idx="${en.index}">还原</button>`}
                    </div>
                  </div>
                `).join("")}
              </div>
            </div>
          `;
        }).join("");
      }

      const logs = lData.logs || [];
      if (!logs.length) {
        lEl.innerHTML = '<div class="field-hint">暂无清理记录。</div>';
      } else {
        lEl.innerHTML = logs.map((lg) => {
          const modeLabel = lg.mode === "permanent"
            ? '<span class="badge protected">直接永久删除</span>'
            : (lg.mode === "quarantine" ? '<span class="badge neutral">安全隔离区</span>' : '<span class="badge safe">Windows 回收站</span>');
          return `
            <div class="batch-card">
              <div class="batch-head">
                <div>
                  <div class="batch-title">${esc(lg.timestamp)} ${modeLabel}${lg.cancelled ? "（中途已安全停止）" : ""}</div>
                  <div class="batch-meta">请求 ${lg.total_requested} · 成功 ${lg.succeeded} · 拦截 ${lg.skipped} · 失败 ${lg.failed} · 释放 ${fmtSize(lg.reclaimed_bytes)}</div>
                </div>
                ${lg.log_file ? `<button class="btn btn-outline btn-xs" data-reveal="${esc(lg.log_file)}">定位日志</button>` : ""}
              </div>
            </div>
          `;
        }).join("");
      }
    } catch (e) {
      toast(`加载隔离区失败：${e.message}`, "err");
    }
  }

  // 三态一体化弹窗：校验进度 → 确认 → 实时清理进度 → 结果汇总
  function setModalProgress(j) {
    document.getElementById("mpPhase").textContent = j.phase || "处理中…";
    document.getElementById("mpPct").textContent = `${Number(j.percent || 0).toFixed(0)}%`;
    const fill = document.getElementById("mpFill");
    fill.style.width = `${Math.max(2, Number(j.percent || 0))}%`;
    fill.className = `progress-fill ${j.status === "running" ? "striped" : j.status}`;
    document.getElementById("mpDoneTotal").textContent = `${j.done || 0} / ${j.total || 0}`;
    const c = j.counters || {};
    document.getElementById("mpOk").textContent = String(c.succeeded ?? 0);
    document.getElementById("mpSkip").textContent = String(c.skipped ?? 0);
    document.getElementById("mpFail").textContent = String(c.failed ?? 0);
    document.getElementById("mpBytes").textContent = fmtSize(c.reclaimed_bytes ?? 0);
    document.getElementById("mpCurrent").textContent = j.current_item || "";
  }

  function statusPillHtml(status) {
    if (status === "cleaned") return '<span class="badge safe">已清理</span>';
    if (status === "blocked") return '<span class="badge protected">已拦截</span>';
    if (status === "failed") return '<span class="badge warn-tag">失败</span>';
    if (status === "cancelled") return '<span class="badge neutral">已取消</span>';
    return '<span class="badge neutral">待处理</span>';
  }

  async function openCleanConfirm(paths, mode) {
    if (!paths.length) return;
    state.pendingCleanPaths = paths;
    state.pendingCleanMode = mode;

    const modal = document.getElementById("cleanModal");
    modal.classList.remove("hidden");
    document.getElementById("cleanModalTitle").textContent = "清理前安全校验";
    document.getElementById("cleanModalStepBadge").textContent = "步骤 1 / 2 · 校验中";
    document.getElementById("cleanModalProgress").classList.remove("hidden");
    document.getElementById("cleanPreviewBanner").classList.add("hidden");
    document.getElementById("cleanModeRow").classList.add("hidden");
    document.getElementById("cleanConfirmCheckRow").classList.add("hidden");
    document.getElementById("btnStopCleanJob").classList.remove("hidden");
    document.getElementById("btnGoQuarantineAfter").classList.add("hidden");
    document.getElementById("btnConfirmClean").classList.remove("hidden");
    document.getElementById("btnConfirmClean").disabled = true;
    document.getElementById("btnCancelClean").textContent = "取消";
    document.getElementById("cleanPreviewList").innerHTML = "";

    try {
      const { job_id } = await apiPost("/api/jobs/preview-clean", { paths, mode });
      state.activeModalJobId = job_id;
      while (true) {
        const info = await apiGet(`/api/jobs/${encodeURIComponent(job_id)}`);
        setModalProgress(info);
        if (info.events?.length) {
          document.getElementById("cleanPreviewList").innerHTML = info.events.slice().reverse().map((r) => `
            <div class="confirm-item">
              <div style="min-width:0;flex:1;">
                <div class="confirm-item-path">${esc(r.path)}</div>
                <div class="field-hint">${esc(r.message)}</div>
              </div>
              <div style="white-space:nowrap;">${r.status === "blocked" ? statusPillHtml("blocked") : `<strong>${fmtSize(r.size_bytes)}</strong>`}</div>
            </div>
          `).join("");
        }
        if (info.status !== "running") {
          state.activeModalJobId = null;
          document.getElementById("btnStopCleanJob").classList.add("hidden");
          if (info.status === "cancelled") {
            document.getElementById("cleanModalStepBadge").textContent = "已取消";
            return;
          }
          const rep = info.result;
          document.getElementById("cleanModalTitle").textContent = "清理前最终确认";
          document.getElementById("cleanModalStepBadge").textContent = "步骤 2 / 2 · 待确认";
          const isPerm = mode === "permanent";
          const banner = document.getElementById("cleanPreviewBanner");
          banner.className = isPerm ? "confirm-banner danger" : "confirm-banner";
          banner.classList.remove("hidden");
          banner.innerHTML = (isPerm ? "<strong>注意：直接永久删除不可恢复（跳过回收站与隔离区）！</strong> " : "") +
            `校验通过 <strong>${rep.succeeded}</strong> 项，预计释放 <strong>${fmtSize(rep.reclaimed_bytes)}</strong>` +
            (rep.skipped ? `（保护锁已拦截 <strong>${rep.skipped}</strong> 项，绝不会执行）` : "") + "。";
          document.getElementById("cleanPreviewModeLabel").textContent = isPerm
            ? "直接永久删除（跳过回收站与隔离区，不可恢复）"
            : (mode === "quarantine" ? "移至同盘安全隔离区（可一键还原）" : "移至 Windows 回收站（失败时自动转隔离区）");
          const checkRow = document.getElementById("cleanConfirmCheckRow");
          checkRow.className = isPerm ? "confirm-check danger" : "confirm-check";
          document.getElementById("cleanConfirmCheckLabel").textContent = isPerm
            ? "我已核对清单不含需要保留的对话或最终交付文件，并明确理解【直接永久删除不可恢复】。"
            : "我已核对清单，确认其中不含需要保留的对话或最终交付文件。";
          const confirmBtn = document.getElementById("btnConfirmClean");
          confirmBtn.className = isPerm ? "btn btn-danger-solid" : "btn btn-primary";
          confirmBtn.textContent = isPerm ? "确认永久删除（不可恢复）" : "确认执行安全清理";
          document.getElementById("cleanModeRow").classList.remove("hidden");
          checkRow.classList.remove("hidden");
          document.getElementById("chkFinalConfirm").checked = false;
          document.getElementById("cleanPreviewList").innerHTML = (rep.results || []).map((r) => `
            <div class="confirm-item">
              <div style="min-width:0;flex:1;">
                <div class="confirm-item-path">${esc(r.path)}</div>
                <div class="field-hint">${esc(r.message)}</div>
              </div>
              <div style="white-space:nowrap;">${r.status === "blocked" ? statusPillHtml("blocked") : `<strong>${fmtSize(r.size_bytes)}</strong>`}</div>
            </div>
          `).join("");
          return;
        }
        await sleep(160);
      }
    } catch (e) {
      toast(`预览校验失败：${e.message}`, "err");
      modal.classList.add("hidden");
    }
  }

  async function executeConfirmedClean() {
    document.getElementById("cleanModalTitle").textContent = "正在执行安全清理";
    document.getElementById("cleanModalStepBadge").textContent = "实时进度";
    document.getElementById("cleanConfirmCheckRow").classList.add("hidden");
    document.getElementById("cleanPreviewBanner").classList.add("hidden");
    document.getElementById("btnConfirmClean").disabled = true;
    document.getElementById("btnConfirmClean").classList.add("hidden");
    document.getElementById("btnCancelClean").disabled = true;
    document.getElementById("btnStopCleanJob").classList.remove("hidden");
    document.getElementById("cleanPreviewList").innerHTML = "";

    try {
      const { job_id } = await apiPost("/api/jobs/clean", {
        paths: state.pendingCleanPaths,
        mode: state.pendingCleanMode,
        confirmed: true,
        permanent_confirmed: state.pendingCleanMode === "permanent",
      });
      state.activeModalJobId = job_id;
      while (true) {
        const info = await apiGet(`/api/jobs/${encodeURIComponent(job_id)}`);
        setModalProgress(info);
        if (info.events?.length) {
          document.getElementById("cleanPreviewList").innerHTML = info.events.slice().reverse().map((r) => `
            <div class="confirm-item">
              <div style="min-width:0;flex:1;">
                <div class="confirm-item-path">${esc(r.path)}</div>
                <div class="field-hint">${esc(r.message)}</div>
              </div>
              <div style="white-space:nowrap;display:flex;align-items:center;gap:6px;">
                <span>${fmtSize(r.size_bytes)}</span>
                ${statusPillHtml(r.status)}
              </div>
            </div>
          `).join("");
        }
        if (info.status !== "running") {
          state.activeModalJobId = null;
          document.getElementById("btnStopCleanJob").classList.add("hidden");
          document.getElementById("btnCancelClean").disabled = false;
          document.getElementById("btnCancelClean").textContent = "完成并刷新";
          document.getElementById("btnGoQuarantineAfter").classList.remove("hidden");
          const rep = info.result;
          document.getElementById("cleanModalTitle").textContent = rep?.cancelled ? "已安全停止" : "清理完成并已复查";
          document.getElementById("cleanModalStepBadge").textContent = rep?.cancelled ? "部分完成" : "已完成";
          const banner = document.getElementById("cleanPreviewBanner");
          banner.className = `confirm-banner ${rep?.failed ? "" : "done"}`;
          banner.classList.remove("hidden");
          banner.innerHTML =
            `本次成功 <strong>${rep.succeeded}</strong> 项，释放 <strong>${fmtSize(rep.reclaimed_bytes)}</strong>，拦截 <strong>${rep.skipped}</strong> 项，失败 <strong>${rep.failed}</strong> 项。` +
            (rep.audit_log ? " 审计日志已保存。" : "");
          state.selectedPaths.clear();
          document.getElementById("flowStep3").className = "flow-pill done";
          await startScanJob(true);
          if (state.view === "explorer" && state.explorer.path) openExplorerDir(state.explorer.path);
          if (state.view === "dates") startDateIndexJob();
          return;
        }
        await sleep(160);
      }
    } catch (e) {
      toast(`清理失败：${e.message}`, "err");
      document.getElementById("btnCancelClean").disabled = false;
      document.getElementById("btnStopCleanJob").classList.add("hidden");
    }
  }

  async function openPreviewModal(path) {
    state.previewPath = path;
    document.getElementById("previewPath").textContent = path;
    document.getElementById("previewContent").textContent = "正在读取…";
    document.getElementById("previewModal").classList.remove("hidden");
    try {
      const data = await apiGet(`/api/preview?path=${encodeURIComponent(path)}`);
      if (!data.allowed) {
        document.getElementById("previewContent").textContent = `[已拦截] ${data.reason}`;
      } else {
        const tail = data.truncated ? "\n\n...（仅展示前 200 行 / 64 KB）" : "";
        document.getElementById("previewContent").textContent = (data.content || "（空文件）") + tail;
      }
    } catch (e) {
      document.getElementById("previewContent").textContent = `预览失败：${e.message}`;
    }
  }

  async function revealPath(path) {
    try {
      const r = await apiPost("/api/reveal", { path });
      toast(r.message, r.ok ? "ok" : "warn");
    } catch (e) {
      toast(`定位失败：${e.message}`, "err");
    }
  }

  // 事件绑定
  function bindEvents() {
    document.getElementById("mainNav").addEventListener("click", (ev) => {
      const btn = ev.target.closest(".nav-item");
      if (btn?.dataset.view) switchView(btn.dataset.view);
    });

    document.getElementById("btnToggleTheme").addEventListener("click", () => {
      document.body.classList.toggle("dark");
      localStorage.setItem("cleanq_theme", document.body.classList.contains("dark") ? "dark" : "light");
    });

    document.getElementById("btnShutdown").addEventListener("click", async () => {
      if (!confirm("确认退出 Clean-Q 并关闭本地服务？")) return;
      try { await apiPost("/api/shutdown"); } catch (_) {}
      toast("服务已退出，可关闭窗口。", "ok");
      setTimeout(() => window.close(), 350);
    });

    document.getElementById("btnRescan").addEventListener("click", () => startScanJob(false));
    document.getElementById("btnHeroScan").addEventListener("click", () => startScanJob(false));
    document.getElementById("btnHeroGoSafe").addEventListener("click", () => {
      state.filters.risk = "safe";
      state.filters.app = "all";
      syncTabButtons();
      switchView("cleaner");
      renderCleanerTable();
    });

    document.getElementById("btnCancelJob").addEventListener("click", async () => {
      if (state.activeDockJobId) {
        await apiPost(`/api/jobs/${encodeURIComponent(state.activeDockJobId)}/cancel`);
      }
    });
    document.getElementById("btnDismissJob").addEventListener("click", () => {
      document.getElementById("jobDock").classList.add("hidden");
    });

    document.getElementById("btnExportMd").addEventListener("click", async () => {
      try {
        const res = await fetch("/api/export?format=md", { headers: { "X-Cleaner-Token": CSRF } });
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "Clean-Q_report.md";
        a.click();
        URL.revokeObjectURL(url);
        toast("已导出 Markdown 报告", "ok");
      } catch (e) {
        toast(`导出失败：${e.message}`, "err");
      }
    });

    // 软件卡片快捷跳转
    document.getElementById("appCards").addEventListener("click", (ev) => {
      const bClean = ev.target.closest("[data-jump-app]");
      if (bClean) {
        state.filters.app = bClean.dataset.jumpApp;
        document.querySelectorAll("#filterAppChips .pill-btn").forEach((x) => {
          x.classList.toggle("active", x.dataset.app === state.filters.app);
        });
        switchView("cleaner");
        renderCleanerTable();
        return;
      }
      const bDir = ev.target.closest("[data-jump-app-dir]");
      if (bDir) {
        const app = bDir.dataset.jumpAppDir;
        const root = (state.scan?.roots || []).find((r) => r.app === app);
        switchView("explorer");
        if (root) openExplorerDir(root.path);
      }
    });

    // 三段式审查 Tabs
    document.getElementById("riskTabs").addEventListener("click", (ev) => {
      const t = ev.target.closest(".seg-tab");
      if (!t) return;
      state.filters.risk = t.dataset.risk;
      syncTabButtons();
      renderCleanerTable();
    });
    document.getElementById("filterAppChips").addEventListener("click", (ev) => {
      const b = ev.target.closest(".pill-btn");
      if (!b) return;
      state.filters.app = b.dataset.app;
      ev.currentTarget.querySelectorAll(".pill-btn").forEach((x) => x.classList.toggle("active", x === b));
      renderCleanerTable();
    });
    document.getElementById("filterTagSelect").addEventListener("change", (ev) => {
      state.filters.tag = ev.target.value;
      renderCleanerTable();
    });
    document.getElementById("cleanerSort").addEventListener("change", (ev) => {
      state.filters.sort = ev.target.value;
      renderCleanerTable();
    });
    document.getElementById("cleanerSearch").addEventListener("input", (ev) => {
      state.filters.q = ev.target.value;
      renderCleanerTable();
    });

    document.getElementById("btnSelectAllVisible").addEventListener("click", () => {
      toggleSelectAllVisible(null);
    });
    document.getElementById("chkSelectAllVisible").addEventListener("change", (ev) => {
      toggleSelectAllVisible(ev.target.checked);
    });
    document.getElementById("btnSelectRecommended").addEventListener("click", () => {
      state.selectedPaths.clear();
      for (const it of state.scan?.items || []) {
        if (it.risk === "safe" && it.recommended) state.selectedPaths.add(it.path);
      }
      renderCleanerTable();
      updateSelectionBar();
      toast("已仅勾选【安全级】推荐项（谨慎审查项仍需手动核查）", "ok");
    });
    document.getElementById("btnClearSelection").addEventListener("click", () => {
      state.selectedPaths.clear();
      renderCleanerTable();
      updateSelectionBar();
    });
    document.getElementById("cleanerTableBody").addEventListener("change", (ev) => {
      const chk = ev.target.closest(".row-chk");
      if (!chk) return;
      if (chk.checked) state.selectedPaths.add(chk.dataset.path);
      else state.selectedPaths.delete(chk.dataset.path);
      chk.closest("tr")?.classList.toggle("selected", chk.checked);
      syncSelectAllCheckbox();
      updateSelectionBar();
    });
    document.getElementById("quickDeleteMode").addEventListener("change", syncQuickModeButtonStyle);
    document.getElementById("btnOpenCleanConfirm").addEventListener("click", () => {
      openCleanConfirm([...state.selectedPaths], document.getElementById("quickDeleteMode").value);
    });

    // 清理弹窗
    document.getElementById("chkFinalConfirm").addEventListener("change", (ev) => {
      document.getElementById("btnConfirmClean").disabled = !ev.target.checked;
    });
    document.getElementById("btnConfirmClean").addEventListener("click", executeConfirmedClean);
    document.getElementById("btnStopCleanJob").addEventListener("click", async () => {
      if (state.activeModalJobId) {
        await apiPost(`/api/jobs/${encodeURIComponent(state.activeModalJobId)}/cancel`);
      }
    });
    const closeClean = () => {
      if (state.activeModalJobId) return;
      document.getElementById("cleanModal").classList.add("hidden");
    };
    document.getElementById("btnCloseCleanModal").addEventListener("click", closeClean);
    document.getElementById("btnCancelClean").addEventListener("click", closeClean);
    document.getElementById("btnGoQuarantineAfter").addEventListener("click", () => {
      document.getElementById("cleanModal").classList.add("hidden");
      switchView("quarantine");
    });

    // 预览弹窗
    document.getElementById("btnClosePreviewModal").addEventListener("click", () => document.getElementById("previewModal").classList.add("hidden"));
    document.getElementById("btnPreviewDone").addEventListener("click", () => document.getElementById("previewModal").classList.add("hidden"));
    document.getElementById("btnPreviewReveal").addEventListener("click", () => { if (state.previewPath) revealPath(state.previewPath); });

    // 全局快捷键：ESC 关闭弹窗，隔离区页面 Ctrl+E 在资源管理器打开选中批次
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        if (!document.getElementById("previewModal").classList.contains("hidden")) {
          document.getElementById("previewModal").classList.add("hidden");
        } else if (!document.getElementById("cleanModal").classList.contains("hidden") && !state.activeModalJobId) {
          document.getElementById("cleanModal").classList.add("hidden");
        }
      } else if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "e" && state.view === "quarantine") {
        if (state.focusedBatchDir) {
          ev.preventDefault();
          revealPath(state.focusedBatchDir);
        }
      }
    });

    // 全局行按钮委托
    document.addEventListener("click", (ev) => {
      const bBrowse = ev.target.closest("[data-browse]");
      if (bBrowse) { switchView("explorer"); openExplorerDir(bBrowse.dataset.browse); return; }
      const bPrev = ev.target.closest("[data-preview]");
      if (bPrev) { openPreviewModal(bPrev.dataset.preview); return; }
      const bRev = ev.target.closest("[data-reveal]");
      if (bRev) { revealPath(bRev.dataset.reveal); return; }
      const bEnter = ev.target.closest("[data-enter-dir]");
      if (bEnter) { openExplorerDir(bEnter.dataset.enterDir); return; }
      const bSingle = ev.target.closest("[data-single-clean]");
      if (bSingle) { openCleanConfirm([bSingle.dataset.singleClean], document.getElementById("quickDeleteMode").value); return; }
      const bRoot = ev.target.closest("[data-root-path]");
      if (bRoot) { openExplorerDir(bRoot.dataset.rootPath); return; }
    });

    // 浏览器路径栏
    document.getElementById("btnExplorerUp").addEventListener("click", () => {
      if (state.explorer.parent) openExplorerDir(state.explorer.parent);
    });
    document.getElementById("btnTogglePathEdit").addEventListener("click", () => {
      const row = document.getElementById("pathEditorRow");
      row.classList.toggle("hidden");
      if (!row.classList.contains("hidden")) document.getElementById("explorerPathInput").focus();
    });
    document.getElementById("btnCancelPathEdit").addEventListener("click", () => {
      document.getElementById("pathEditorRow").classList.add("hidden");
    });
    document.getElementById("btnExplorerGo").addEventListener("click", () => {
      const p = document.getElementById("explorerPathInput").value.trim();
      if (p) { document.getElementById("pathEditorRow").classList.add("hidden"); openExplorerDir(p); }
    });
    document.getElementById("explorerPathInput").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        const p = ev.target.value.trim();
        if (p) { document.getElementById("pathEditorRow").classList.add("hidden"); openExplorerDir(p); }
      }
    });
    document.getElementById("btnExplorerReveal").addEventListener("click", () => {
      if (state.explorer.path) revealPath(state.explorer.path);
    });
    document.getElementById("explorerFilterChips").addEventListener("click", (ev) => {
      const b = ev.target.closest(".pill-btn"); if (!b) return;
      state.explorer.filter = b.dataset.efilter;
      ev.currentTarget.querySelectorAll(".pill-btn").forEach((x) => x.classList.toggle("active", x === b));
      if (state.explorer.path) openExplorerDir(state.explorer.path);
    });
    document.getElementById("chkShowHidden").addEventListener("change", (ev) => {
      state.explorer.hidden = ev.target.checked;
      if (state.explorer.path) openExplorerDir(state.explorer.path);
    });
    document.getElementById("explorerSearch").addEventListener("input", (ev) => {
      state.explorer.q = ev.target.value;
      if (state.explorer.path) openExplorerDir(state.explorer.path);
    });

    // 日期页
    document.getElementById("btnRefreshDates").addEventListener("click", startDateIndexJob);
    document.getElementById("dateRiskChips").addEventListener("click", (ev) => {
      const b = ev.target.closest(".pill-btn"); if (!b) return;
      state.dateFilter.risk = b.dataset.drisk;
      ev.currentTarget.querySelectorAll(".pill-btn").forEach((x) => x.classList.toggle("active", x === b));
      renderDateFiles();
    });
    document.getElementById("dateSearch").addEventListener("input", (ev) => {
      state.dateFilter.q = ev.target.value;
      renderDateFiles();
    });

    // 隔离区（还原和彻底清空均走带进度条的后台任务，失败持久展示原因！）
    document.getElementById("btnRefreshQuarantine").addEventListener("click", loadQuarantineAndLogs);
    document.getElementById("quarantineList").addEventListener("click", async (ev) => {
      const card = ev.target.closest("[data-batch-dir-card]");
      if (card) {
        state.focusedBatchDir = card.dataset.batchDirCard;
        document.querySelectorAll("#quarantineList .batch-card").forEach((c) => {
          c.classList.toggle("focused", c === card);
        });
      }
      const bDismissErr = ev.target.closest("[data-dismiss-qerr]");
      if (bDismissErr) {
        delete state.quarantineErrors[bDismissErr.dataset.dismissQerr];
        loadQuarantineAndLogs();
        return;
      }
      const bItem = ev.target.closest("[data-restore-item]");
      if (bItem) {
        try {
          await runDockJob("/api/jobs/restore", {
            batch_id: bItem.dataset.restoreItem,
            index: Number(bItem.dataset.restoreIdx),
          }, async (res) => {
            toast(`已还原 ${res.restored} 项${res.errors?.length ? "；错误：" + res.errors.join(" ") : ""}`, res.errors?.length ? "warn" : "ok");
            loadQuarantineAndLogs();
          });
        } catch (e) {
          toast(`还原失败：${e.message}`, "err");
        }
        return;
      }
      const bBatch = ev.target.closest("[data-restore-batch]");
      if (bBatch) {
        try {
          await runDockJob("/api/jobs/restore", { batch_id: bBatch.dataset.restoreBatch }, async (res) => {
            toast(`整批还原 ${res.restored} 项${res.errors?.length ? "；注意：" + res.errors.join(" ") : ""}`, res.errors?.length ? "warn" : "ok");
            loadQuarantineAndLogs();
          });
        } catch (e) {
          toast(`整批还原失败：${e.message}`, "err");
        }
        return;
      }
      const bPurge = ev.target.closest("[data-purge-batch]");
      if (bPurge) {
        const bid = bPurge.dataset.purgeBatch;
        const bdir = bPurge.dataset.purgeDir || "";
        const bkey = bPurge.dataset.purgeKey || bid;
        if (!confirm(`确定要彻底删除隔离区批次 ${bid} 吗？\n删除后将直接从列表移除且无法还原。`)) return;
        state.busyBatchKeys.add(bkey);
        delete state.quarantineErrors[bkey];
        bPurge.disabled = true;
        bPurge.textContent = "清空中…";
        try {
          await runDockJob("/api/jobs/purge", {
            batch_id: bid,
            batch_dir: bdir,
            confirmed: true,
          }, async (res) => {
            if (res.verified_gone) {
              delete state.quarantineErrors[bkey];
              toast(`已彻底清空批次 ${bid}（删除 ${res.deleted_files || 0} 个文件）`, "ok");
            } else {
              state.quarantineErrors[bkey] = res;
              toast(`批次 ${bid} 部分未能删除（失败 ${res.failed_count || 0} 处），请查看卡片内原因`, "err");
            }
          });
        } catch (e) {
          state.quarantineErrors[bkey] = {
            deleted_files: 0,
            failed_count: 1,
            errors: [e.message],
          };
          toast(`清空失败：${e.message}`, "err");
        } finally {
          state.busyBatchKeys.delete(bkey);
          loadQuarantineAndLogs();
        }
      }
    });

    // 设置页
    document.getElementById("btnAddExtraRoot").addEventListener("click", () => {
      const input = document.getElementById("cfgExtraRoot");
      const val = input.value.trim();
      if (!val) return;
      state.config.extra_roots = state.config.extra_roots || [];
      if (!state.config.extra_roots.includes(val)) {
        state.config.extra_roots.push(val);
        renderExtraRoots();
      }
      input.value = "";
    });
    document.getElementById("extraRootsTags").addEventListener("click", (ev) => {
      const btn = ev.target.closest("[data-remove-root]");
      if (!btn) return;
      state.config.extra_roots.splice(Number(btn.dataset.removeRoot), 1);
      renderExtraRoots();
    });
    document.getElementById("btnSaveConfig").addEventListener("click", async () => {
      try {
        const res = await apiPost("/api/config", {
          retention_days: Number(document.getElementById("cfgRetentionDays").value),
          delete_mode: document.getElementById("cfgDeleteMode").value,
          quarantine_fallback: document.getElementById("cfgFallback").checked,
          include_optional_related: document.getElementById("cfgOptionalRelated").checked,
          extra_roots: state.config.extra_roots || [],
        });
        state.config = res.config;
        applyConfigToUI();
        syncQuickModeButtonStyle();
        toast("设置已保存，正在重新扫描…", "ok");
        await startScanJob(true);
      } catch (e) {
        toast(`保存失败：${e.message}`, "err");
      }
    });
  }

  function syncTabButtons() {
    document.querySelectorAll("#riskTabs .seg-tab").forEach((t) => {
      t.classList.toggle("active", t.dataset.risk === state.filters.risk);
    });
  }

  init();
})();
