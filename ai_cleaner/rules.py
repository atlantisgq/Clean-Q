"""三款软件目录清单与保守垃圾发现规则。

规则参考来源（设计理念与路径经验，零黑盒代码）：
- IamRamgarhia/AICacheCleaner: 三色安全分级、默认回收站、离线隐私、Electron/.gemini/.codex 规则思路
- BISTU-guheihei/DSH-SessionManager: DSH 外部独立清理、活跃会话保护、清理后复查机制
- openai/codex 社区 issue: Q*.tmp、MSIX framework 残留、primary-download、.sandbox 日期日志、Documents\\Codex 日期目录
"""

from __future__ import annotations

import hashlib
import os
import re
import time
from datetime import datetime
from pathlib import Path

from .metadata import MetadataStore
from .models import (
    APP_ANTIGRAVITY,
    APP_CODEX,
    APP_DSH,
    APP_SYSTEM,
    AppRoot,
    CleanerConfig,
    CleanupItem,
    RISK_PROTECTED,
    RISK_REVIEW,
    RISK_SAFE,
)
from .safety import (
    EnvironmentPaths,
    SafetyPolicy,
    get_drive,
    is_date_named,
    is_deliverable_file,
    is_dir_empty,
    is_hidden_entry,
    is_reparse_point,
    is_script_file,
    long_path,
    norm_path,
)


ELECTRON_SAFE_CACHE_SUBDIRS = [
    ("Cache", "Chromium 网页缓存（自动重建）"),
    ("Code Cache", "JS / Wasm 编译缓存（自动重建）"),
    ("GPUCache", "GPU 着色器缓存（自动重建）"),
    ("GrShaderCache", "Skia 图形着色器缓存（自动重建）"),
    ("ShaderCache", "Shader 缓存（自动重建）"),
    ("DawnGraphiteCache", "Dawn Graphite 缓存（自动重建）"),
    ("DawnWebGPUCache", "Dawn WebGPU 缓存（自动重建）"),
    ("GPUPersistentCache", "GPU 持久化缓存（自动重建）"),
]


def _make_id(prefix: str, path: str) -> str:
    h = hashlib.sha1(f"{prefix}:{path.lower()}".encode("utf-8", errors="ignore")).hexdigest()[:12]
    return f"{prefix}-{h}"


def _fmt_mtime(ts: float) -> str:
    if not ts or ts <= 0:
        return ""
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, ValueError):
        return ""


def _dir_stats(path: str) -> tuple[int, int, float, bool]:
    """返回 (size_bytes, file_count, newest_mtime, has_deliverable_like)。绝不跟随符号链接。"""
    npath = norm_path(path)
    lp = long_path(npath)
    if not os.path.exists(lp):
        return 0, 0, 0.0, False
    if os.path.isfile(lp):
        try:
            st = os.lstat(lp)
            return st.st_size, 1, st.st_mtime, is_deliverable_file(npath)
        except OSError:
            return 0, 0, 0.0, False
    total_sz = 0
    total_fc = 0
    newest = 0.0
    has_deliv = False
    try:
        for root, dirs, files in os.walk(lp, followlinks=False):
            # 过滤 Reparse Point 目录防止跨界递归
            dirs[:] = [d for d in dirs if not is_reparse_point(os.path.join(root, d))]
            for fn in files:
                fp = os.path.join(root, fn)
                try:
                    st = os.lstat(fp)
                except OSError:
                    continue
                total_sz += st.st_size
                total_fc += 1
                if st.st_mtime > newest:
                    newest = st.st_mtime
                if not has_deliv and is_deliverable_file(fn):
                    has_deliv = True
    except OSError:
        pass
    if newest == 0.0:
        try:
            newest = os.lstat(lp).st_mtime
        except OSError:
            pass
    return total_sz, total_fc, newest, has_deliv


def _read_version_text(dir_path: str) -> str:
    vf = os.path.join(dir_path, "version")
    if os.path.isfile(vf):
        try:
            return Path(vf).read_text(encoding="utf-8", errors="replace").strip()[:40]
        except OSError:
            pass
    return ""


def _build_item(
    *,
    prefix: str,
    app: str,
    category: str,
    title: str,
    path: str,
    risk: str,
    reason: str,
    recommended: bool = False,
    app_running: bool = False,
    session_id: str = "",
    session_title: str = "",
    extra_tags: list[str] | None = None,
    extra_warnings: list[str] | None = None,
    source_rule: str = "",
    compute_stats: bool = True,
    precomputed: tuple[int, int, float, bool] | None = None,
) -> CleanupItem | None:
    npath = norm_path(path)
    lp = long_path(npath)
    if not os.path.exists(lp):
        return None
    if is_reparse_point(npath):
        return None

    is_dir = os.path.isdir(lp)
    if precomputed is not None:
        sz, fc, mtime, has_deliv = precomputed
    elif compute_stats:
        sz, fc, mtime, has_deliv = _dir_stats(npath)
    else:
        sz, fc, mtime, has_deliv = 0, 0, 0.0, False

    hidden = is_hidden_entry(npath)
    date_named = is_date_named(os.path.basename(npath))
    script = (not is_dir) and is_script_file(npath)
    empty = is_dir and fc == 0

    tags = list(extra_tags or [])
    if hidden and "隐藏" not in tags:
        tags.append("隐藏")
    if date_named and "日期命名" not in tags:
        tags.append("日期命名")
    if script and "脚本" not in tags:
        tags.append("脚本")
    if empty and "空目录" not in tags:
        tags.append("空目录")

    warnings = list(extra_warnings or [])
    if has_deliv:
        warnings.append("目录内检测到文档/表格/演示/PDF 类文件，请务必先展开核查")
    if app_running and risk == RISK_SAFE and category == "网页/GPU缓存":
        warnings.append("对应软件正在运行，建议关闭后再清理此缓存")

    return CleanupItem(
        id=_make_id(prefix, npath),
        app=app,
        category=category,
        title=title,
        path=npath,
        risk=risk,
        reason=reason,
        size_bytes=sz,
        file_count=fc,
        is_dir=is_dir,
        is_hidden=hidden,
        is_date_named=date_named,
        is_script=script,
        is_empty=empty,
        mtime=mtime,
        mtime_str=_fmt_mtime(mtime),
        session_id=session_id,
        session_title=session_title,
        recommended=recommended and risk == RISK_SAFE and not (has_deliv and not empty),
        app_running=app_running,
        warnings=warnings,
        tags=tags,
        drive=get_drive(npath),
        source_rule=source_rule,
    )


def discover_app_roots(env: EnvironmentPaths, config: CleanerConfig) -> list[AppRoot]:
    """列出三款软件及 C/D 盘全部相关目录（用于目录浏览器和总览）。"""
    roots: list[AppRoot] = []

    def add(rid: str, app: str, label: str, path: str, role: str, risk: str, note: str = "") -> None:
        npath = norm_path(path)
        exists = os.path.exists(long_path(npath))
        if not exists:
            return
        roots.append(
            AppRoot(
                id=_make_id(rid, npath),
                app=app,
                label=label,
                path=npath,
                drive=get_drive(npath),
                role=role,
                risk=risk,
                exists=True,
                is_hidden=is_hidden_entry(npath),
                note=note,
            )
        )

    # ChatGPT 桌面端 (Codex)
    add("root_cdx", APP_CODEX, "Codex 用户数据 (.codex)", os.path.join(env.home, ".codex"), "data", RISK_PROTECTED, "含全部对话 sessions、数据库、技能与认证，仅子缓存/临时文件可清理")
    add("root_cdx", APP_CODEX, "Codex 日期工作目录 (Documents\\Codex)", os.path.join(env.documents, "Codex"), "workspace", RISK_REVIEW, "按日期命名的任务目录：outputs 为最终交付物严格保护，work/tmp 供审查")
    for pkg in env.codex_packages():
        base = os.path.basename(pkg)
        is_rt = "primaryruntime" in base.lower()
        add(
            "root_cdx",
            APP_CODEX,
            f"MSIX 运行时包 ({base[:34]})" if is_rt else f"ChatGPT/Codex 主包 ({base})",
            pkg,
            "install" if is_rt else "cache",
            RISK_PROTECTED if is_rt else RISK_REVIEW,
            "已安装的运行时包（保护）" if is_rt else "LocalCache 中包含大量旧 MSIX 安装包残留与网页缓存",
        )
    add("root_cdx", APP_CODEX, "OpenAI 本地运行时 (Local\\OpenAI)", os.path.join(env.localappdata, "OpenAI"), "install", RISK_PROTECTED, "Codex 可执行运行时与 Node 组件")
    add("root_cdx", APP_CODEX, "Codex Roaming 目录", os.path.join(env.appdata, "Codex"), "data", RISK_PROTECTED, "Roaming 配置")
    add("root_cdx", APP_CODEX, "桌面更新脚本 (chatgpt-updater)", os.path.join(env.desktop, "chatgpt-updater"), "related", RISK_PROTECTED, "用户手动保留的更新脚本")

    # Antigravity
    add("root_ag", APP_ANTIGRAVITY, "Antigravity 主目录 (.gemini\\antigravity)", os.path.join(env.home, ".gemini", "antigravity"), "data", RISK_PROTECTED, "conversations/日志/交付物保护，brain/*/scratch 与 browser_sandbox 供审查")
    add("root_ag", APP_ANTIGRAVITY, "Antigravity 配置与技能 (.gemini\\config)", os.path.join(env.home, ".gemini", "config"), "data", RISK_PROTECTED, "全局配置、已安装技能与插件")
    add("root_ag", APP_ANTIGRAVITY, "Antigravity 网页缓存与状态 (Roaming)", os.path.join(env.appdata, "Antigravity"), "cache", RISK_REVIEW, "包含大量可重建网页缓存及登录态（仅清 Cache 类）")
    add("root_ag", APP_ANTIGRAVITY, "Antigravity 更新缓存 (Local\\antigravity-updater)", os.path.join(env.localappdata, "antigravity-updater"), "updater", RISK_SAFE, "安装/更新包残留")
    add("root_ag", APP_ANTIGRAVITY, "Antigravity 本地运行时 (Local\\Antigravity)", os.path.join(env.localappdata, "Antigravity"), "install", RISK_REVIEW, "含 python/bin（保护）与 staging 更新暂存（可清）")
    add("root_ag", APP_ANTIGRAVITY, "Antigravity 安装程序 (Programs)", os.path.join(env.localappdata, "Programs", "Antigravity"), "install", RISK_PROTECTED, "当前程序安装目录")
    add("root_ag", APP_ANTIGRAVITY, "Antigravity 汉化辅助 (antigravity-hans)", os.path.join(env.appdata, "antigravity-hans"), "related", RISK_PROTECTED, "汉化辅助状态")

    # DeepSeek Harness
    add("root_dsh", APP_DSH, "DSH 用户数据 (.dsh)", os.path.join(env.home, ".dsh"), "data", RISK_PROTECTED, "含全部对话、附件、技能、运行时，仅 cache 子项供审查")
    add("root_dsh", APP_DSH, "DSH 桌面缓存与状态 (Roaming\\@deepseek-ai)", os.path.join(env.appdata, "@deepseek-ai", "dsh-desktop"), "cache", RISK_REVIEW, "包含可重建 Cache 及受保护的登录状态")
    add("root_dsh", APP_DSH, "DSH 更新缓存 (dsh-desktop-updater)", os.path.join(env.localappdata, "@deepseek-aidsh-desktop-updater"), "updater", RISK_SAFE, "更新安装包残留")
    add("root_dsh", APP_DSH, "DSH 文档工作区 (Documents\\deepseek-harness)", os.path.join(env.documents, "deepseek-harness"), "workspace", RISK_PROTECTED, "用户项目工作区与成果文件")
    add("root_dsh", APP_DSH, "DSH 壁纸引擎 (.dsh-wallpaper-engine)", os.path.join(env.home, ".dsh-wallpaper-engine"), "related", RISK_REVIEW, "插件数据，仅 cache 子目录供审查")
    active_dsh, leftover_dsh = env.dsh_install_dirs()
    for d in active_dsh:
        ver = _read_version_text(d)
        add("root_dsh", APP_DSH, f"DSH 当前安装 ({os.path.basename(d)} {ver})".strip(), d, "install", RISK_PROTECTED, "当前活跃版本安装目录")
    for d in leftover_dsh:
        ver = _read_version_text(d)
        add("root_dsh", APP_DSH, f"DSH 更新残留 ({os.path.basename(d)} {ver})".strip(), d, "leftover", RISK_REVIEW, "更新中断遗留的旧版本安装目录")

    # C / D 盘与关联目录
    add("root_sys", APP_SYSTEM, "用户临时目录 (AppData\\Local\\Temp)", env.temp, "temp", RISK_REVIEW, "仅筛选与三款软件相关的临时文件/目录")
    add("root_sys", APP_SYSTEM, "CC Switch 数据与备份 (.cc-switch)", os.path.join(env.home, ".cc-switch"), "related", RISK_REVIEW, "跨软件技能/配置切换器，skill-backups 可按需审查")
    add("root_sys", APP_SYSTEM, "C 盘用户目录 (隐藏项与相关目录)", env.home, "related", RISK_PROTECTED, "用于查看 C 盘用户主目录下的隐藏文件与 AI 工具目录")
    if env.d_drive and os.path.isdir(env.d_drive):
        add("root_sys", APP_SYSTEM, "D 盘根目录", env.d_drive, "related", RISK_PROTECTED, "浏览 D 盘软件、隐藏项、缓存及更新残留目录")
        user_name = os.path.basename(env.home.rstrip("\\/"))
        if user_name:
            d_user = os.path.join(env.d_drive, user_name)
            if os.path.isdir(d_user):
                add("root_sys", APP_SYSTEM, f"D 盘用户目录 (D:\\{user_name})", d_user, "related", RISK_PROTECTED, "浏览 D 盘个人文件夹")
    for extra in config.extra_roots:
        if extra and os.path.isdir(extra):
            add("root_extra", APP_SYSTEM, f"自定义目录 ({os.path.basename(extra) or extra})", extra, "related", RISK_REVIEW, "用户添加的只读浏览目录")

    return roots


def scan_codex_items(
    env: EnvironmentPaths,
    policy: SafetyPolicy,
    meta: MetadataStore,
    config: CleanerConfig,
    is_running: bool,
) -> list[CleanupItem]:
    items: list[CleanupItem] = []
    now = time.time()
    cutoff = now - max(0, config.retention_days) * 86400

    # 1. MSIX 主包中的旧框架包残留与网页缓存
    installed_rt_versions: set[str] = set()
    for p in env.codex_packages():
        m = re.search(r"primaryruntime\.(v[\d\-]+)", os.path.basename(p).lower())
        if m:
            installed_rt_versions.add(m.group(1))

    pkg = env.codex_main_package()
    if pkg:
        lc = os.path.join(pkg, "LocalCache")
        if os.path.isdir(lc):
            for name in sorted(os.listdir(lc)):
                full = os.path.join(lc, name)
                if not os.path.isdir(full) or is_reparse_point(full):
                    continue
                low = name.lower()
                if low.startswith("codex-windows-runtime-framework-"):
                    # 检查内部 msix 版本
                    is_old = False
                    ver_label = ""
                    try:
                        for fn in os.listdir(full):
                            m = re.search(r"(v\d+-\d+-\d+-\d+)", fn.lower())
                            if m:
                                ver_label = m.group(1)
                                if installed_rt_versions and ver_label not in installed_rt_versions:
                                    is_old = True
                    except OSError:
                        pass
                    reason = (
                        f"已淘汰的旧版本运行时安装包缓存 ({ver_label})，当前系统已安装新版本，可安全清理。"
                        if is_old
                        else f"已完成安装的运行时安装包缓存 ({ver_label or name})，如后续无需离线重装可安全清理。"
                    )
                    it = _build_item(
                        prefix="cdx_fw",
                        app=APP_CODEX,
                        category="安装包/更新残留",
                        title=f"Codex 运行时安装包缓存 ({ver_label or name})",
                        path=full,
                        risk=RISK_SAFE,
                        reason=reason,
                        recommended=True,
                        app_running=is_running,
                        extra_tags=["MSIX残留"] + (["旧版本"] if is_old else ["已安装"]),
                        source_rule="codex_msix_framework_cache",
                    )
                    if it:
                        items.append(it)
                elif low == "primary-download":
                    it = _build_item(
                        prefix="cdx_dl",
                        app=APP_CODEX,
                        category="安装包/更新残留",
                        title="Codex 运行时下载缓存 (primary-download)",
                        path=full,
                        risk=RISK_SAFE,
                        reason="OpenAI Codex 主包下载运行时框架后遗留的下载缓存，不影响已安装程序与对话。",
                        recommended=True,
                        app_running=is_running,
                        extra_tags=["下载缓存"],
                        source_rule="codex_primary_download",
                    )
                    if it:
                        items.append(it)

        # Codex Web Chromium 缓存
        web_codex = os.path.join(lc, "Roaming", "Codex", "web", "Codex")
        web_default = os.path.join(web_codex, "Default")
        for base_dir, label_prefix in [(web_default, "ChatGPT/Codex 主视图"), (web_codex, "ChatGPT/Codex Web")]:
            for sub, desc in ELECTRON_SAFE_CACHE_SUBDIRS:
                cand = os.path.join(base_dir, sub)
                if os.path.isdir(cand):
                    it = _build_item(
                        prefix="cdx_cache",
                        app=APP_CODEX,
                        category="网页/GPU缓存",
                        title=f"{label_prefix} {sub}",
                        path=cand,
                        risk=RISK_SAFE,
                        reason=f"{desc}。不触碰 Local Storage / Cookie / 登录状态。",
                        recommended=True,
                        app_running=is_running,
                        source_rule="codex_web_cache",
                    )
                    if it and it.size_bytes > 0:
                        items.append(it)

        # 大型组件缓存 (component_crx_cache)
        crx = os.path.join(web_codex, "component_crx_cache")
        if os.path.isdir(crx):
            it = _build_item(
                prefix="cdx_crx",
                app=APP_CODEX,
                category="网页/GPU缓存",
                title="ChatGPT/Codex 浏览器组件缓存 (component_crx_cache)",
                path=crx,
                risk=RISK_REVIEW,
                reason="Chromium 组件更新缓存，通常会自动重新下载，保守列为需审查。",
                app_running=is_running,
                source_rule="codex_crx_cache",
            )
            if it and it.size_bytes > 0:
                items.append(it)

        # 浏览器性能度量缓存
        pma = os.path.join(web_codex, "BrowserMetrics-spare.pma")
        if os.path.isfile(pma):
            it = _build_item(
                prefix="cdx_pma",
                app=APP_CODEX,
                category="隐藏与临时文件",
                title="Codex 浏览器度量缓存 (BrowserMetrics-spare.pma)",
                path=pma,
                risk=RISK_SAFE,
                reason="Chromium 性能度量预分配临时文件，可安全清理。",
                recommended=True,
                app_running=is_running,
                source_rule="codex_metrics_pma",
            )
            if it:
                items.append(it)

        # Service Worker CacheStorage
        sw = os.path.join(web_default, "Service Worker", "CacheStorage")
        if os.path.isdir(sw):
            it = _build_item(
                prefix="cdx_sw",
                app=APP_CODEX,
                category="网页/GPU缓存",
                title="Codex Service Worker 缓存",
                path=sw,
                risk=RISK_REVIEW,
                reason="离线资源缓存，通常可重建，保守列为审查。",
                app_running=is_running,
                source_rule="codex_sw_cache",
            )
            if it and it.size_bytes > 0:
                items.append(it)

        # 按日期的日志 (LocalCache\Local\Codex\Logs\YYYY\...)
        logs_root = os.path.join(lc, "Local", "Codex", "Logs")
        if os.path.isdir(logs_root):
            sz, fc, mtime, has_d = _dir_stats(logs_root)
            if fc > 0:
                is_old = mtime <= cutoff
                it = _build_item(
                    prefix="cdx_logs",
                    app=APP_CODEX,
                    category="日志与崩溃报告",
                    title="Codex 运行日志 (Local\\Codex\\Logs)",
                    path=logs_root,
                    risk=RISK_SAFE if is_old else RISK_REVIEW,
                    reason="按日期存放的运行诊断日志，不含对话记录。" if is_old else f"包含近 {config.retention_days} 天内的新日志，建议保留或人工审查。",
                    recommended=is_old,
                    app_running=is_running,
                    precomputed=(sz, fc, mtime, has_d),
                    extra_tags=["日志"],
                    source_rule="codex_logs",
                )
                if it:
                    items.append(it)

    # 2. ~/.codex 隐藏临时文件、日期沙盒日志、远程目录缓存
    dot_codex = os.path.join(env.home, ".codex")
    if os.path.isdir(dot_codex):
        # 写入中断的 .bak.tmp-* 文件
        try:
            for name in sorted(os.listdir(dot_codex)):
                if ".bak.tmp-" in name.lower():
                    full = os.path.join(dot_codex, name)
                    if os.path.isfile(full):
                        it = _build_item(
                            prefix="cdx_baktmp",
                            app=APP_CODEX,
                            category="隐藏与临时文件",
                            title=f"Codex 临时中断备份 ({name[:40]}…)" if len(name) > 40 else name,
                            path=full,
                            risk=RISK_SAFE,
                            reason="状态文件原子写入中断遗留的隐藏临时文件（正式 .codex-global-state.json 完好保留）。",
                            recommended=True,
                            app_running=is_running,
                            source_rule="codex_bak_tmp",
                        )
                        if it:
                            items.append(it)
        except OSError:
            pass

        # .sandbox/sandbox.YYYY-MM-DD.log
        sandbox_dir = os.path.join(dot_codex, ".sandbox")
        if os.path.isdir(sandbox_dir):
            try:
                for name in sorted(os.listdir(sandbox_dir)):
                    low = name.lower()
                    if low.startswith("sandbox.") and low.endswith(".log"):
                        full = os.path.join(sandbox_dir, name)
                        if os.path.isfile(full):
                            sz, fc, mtime, has_d = _dir_stats(full)
                            is_old = mtime <= cutoff
                            it = _build_item(
                                prefix="cdx_sblog",
                                app=APP_CODEX,
                                category="日志与崩溃报告",
                                title=f"Codex 沙盒日期日志 ({name})",
                                path=full,
                                risk=RISK_SAFE if is_old else RISK_REVIEW,
                                reason="按日期生成的沙盒调试日志，不含对话记录。" if is_old else f"近 {config.retention_days} 天内的沙盒日志，保守保留。",
                                recommended=is_old,
                                precomputed=(sz, fc, mtime, has_d),
                                extra_tags=["日志", "日期命名"],
                                source_rule="codex_sandbox_date_log",
                            )
                            if it:
                                items.append(it)
            except OSError:
                pass

        # .tmp/bundled-marketplaces/*.staging-*（空残留）及其他 .tmp 项
        dot_tmp = os.path.join(dot_codex, ".tmp")
        if os.path.isdir(dot_tmp):
            bm = os.path.join(dot_tmp, "bundled-marketplaces")
            if os.path.isdir(bm):
                try:
                    for name in sorted(os.listdir(bm)):
                        if ".staging-" in name.lower():
                            full = os.path.join(bm, name)
                            if os.path.isdir(full):
                                sz, fc, mtime, has_d = _dir_stats(full)
                                is_empty = fc == 0
                                it = _build_item(
                                    prefix="cdx_stage",
                                    app=APP_CODEX,
                                    category="隐藏与临时文件",
                                    title=f"Codex 插件暂存目录 ({name[:36]}…)",
                                    path=full,
                                    risk=RISK_SAFE if is_empty else RISK_REVIEW,
                                    reason="插件市场解包遗留的空 staging 目录。" if is_empty else "插件暂存目录（非空），请审查后再清理。",
                                    recommended=is_empty,
                                    precomputed=(sz, fc, mtime, has_d),
                                    source_rule="codex_tmp_staging",
                                )
                                if it:
                                    items.append(it)
                except OSError:
                    pass
            # .tmp/plugins（插件临时展开目录，仅审查）
            tmp_plugins = os.path.join(dot_tmp, "plugins")
            if os.path.isdir(tmp_plugins):
                it = _build_item(
                    prefix="cdx_tmpp",
                    app=APP_CODEX,
                    category="隐藏与临时文件",
                    title="Codex 插件临时目录 (.codex\\.tmp\\plugins)",
                    path=tmp_plugins,
                    risk=RISK_REVIEW,
                    reason="Codex 内部插件临时缓存，正常情况下可重建，但建议关闭 Codex 后谨慎审查。",
                    app_running=is_running,
                    source_rule="codex_dot_tmp_plugins",
                )
                if it and it.size_bytes > 0:
                    items.append(it)

        # .codex/cache 大体积远程目录缓存
        cache_dir = os.path.join(dot_codex, "cache")
        if os.path.isdir(cache_dir):
            for sub in sorted(os.listdir(cache_dir)):
                full = os.path.join(cache_dir, sub)
                if os.path.isdir(full):
                    it = _build_item(
                        prefix="cdx_rcache",
                        app=APP_CODEX,
                        category="大型缓存",
                        title=f"Codex 远程缓存 ({sub})",
                        path=full,
                        risk=RISK_REVIEW,
                        reason="插件/应用目录缓存，重新联网时会拉取，保守列为人工审查（remote_plugin_catalog 往往较大）。",
                        app_running=is_running,
                        source_rule="codex_remote_cache",
                    )
                    if it and it.size_bytes >= 256 * 1024:
                        items.append(it)

        # ~/.codex/plugins/.remote-plugin-install-staging
        rps = os.path.join(dot_codex, "plugins", ".remote-plugin-install-staging")
        if os.path.isdir(rps) and not is_dir_empty(rps):
            it = _build_item(
                prefix="cdx_rps",
                app=APP_CODEX,
                category="隐藏与临时文件",
                title="Codex 远程插件安装暂存",
                path=rps,
                risk=RISK_REVIEW,
                reason="插件安装暂存残留。",
                source_rule="codex_plugin_staging",
            )
            if it:
                items.append(it)

    # 3. Documents\Codex 日期命名任务目录（严格保护 outputs！）
    doc_codex = os.path.join(env.documents, "Codex")
    if os.path.isdir(doc_codex):
        try:
            for date_name in sorted(os.listdir(doc_codex)):
                date_dir = os.path.join(doc_codex, date_name)
                if not os.path.isdir(date_dir) or is_reparse_point(date_dir):
                    continue
                if is_dir_empty(date_dir):
                    it = _build_item(
                        prefix="cdx_emptydate",
                        app=APP_CODEX,
                        category="空日期目录",
                        title=f"Codex 空日期目录 ({date_name})",
                        path=date_dir,
                        risk=RISK_SAFE,
                        reason="该日期文件夹内没有任何文件（完全为空），清理后不会影响任何对话或交付物。",
                        recommended=True,
                        extra_tags=["日期命名", "空目录"],
                        source_rule="codex_empty_date_dir",
                    )
                    if it:
                        items.append(it)
                    continue

                # 非空日期目录：只扫描 task/work 与 task/tmp，绝对跳过 outputs！
                for task_name in sorted(os.listdir(date_dir)):
                    task_dir = os.path.join(date_dir, task_name)
                    if not os.path.isdir(task_dir) or is_reparse_point(task_dir):
                        continue
                    for sub_name in ("tmp", "work"):
                        work_dir = os.path.join(task_dir, sub_name)
                        if not os.path.isdir(work_dir) or is_reparse_point(work_dir):
                            continue
                        # 把大体积依赖目录 node_modules / .venv / __pycache__ 单独拆出
                        nm = os.path.join(work_dir, "node_modules")
                        if os.path.isdir(nm) and not is_reparse_point(nm):
                            it = _build_item(
                                prefix="cdx_nm",
                                app=APP_CODEX,
                                category="过程性文件",
                                title=f"{date_name} / {task_name} ({sub_name}\\node_modules)",
                                path=nm,
                                risk=RISK_REVIEW,
                                reason="Codex 任务工作目录中残留的 Node 依赖包，属于过程性可重建环境，不影响 outputs 交付文件。",
                                extra_tags=["日期命名", "依赖缓存"],
                                source_rule="codex_work_node_modules",
                            )
                            if it:
                                items.append(it)

                        # 单独列出过程性脚本和其余 work/tmp 文件（绝不与 node_modules 重复父子）
                        try:
                            for entry in sorted(os.listdir(work_dir)):
                                if entry.lower() in ("node_modules", "outputs"):
                                    continue
                                ep = os.path.join(work_dir, entry)
                                if is_reparse_point(ep):
                                    continue
                                sz, fc, mtime, has_d = _dir_stats(ep)
                                if os.path.isfile(ep) and is_script_file(ep):
                                    it = _build_item(
                                        prefix="cdx_script",
                                        app=APP_CODEX,
                                        category="过程脚本",
                                        title=f"{date_name} / {task_name} / {sub_name}\\{entry}",
                                        path=ep,
                                        risk=RISK_REVIEW,
                                        reason="Codex 对话过程目录中生成的脚本（非 outputs 交付文件）。建议点击预览确认不再需要后再清理。",
                                        precomputed=(sz, fc, mtime, has_d),
                                        extra_tags=["日期命名", "脚本", f"{sub_name}目录"],
                                        source_rule="codex_work_script",
                                    )
                                    if it:
                                        items.append(it)
                                elif os.path.isdir(ep) or os.path.isfile(ep):
                                    if os.path.isdir(ep) and fc == 0:
                                        it = _build_item(
                                            prefix="cdx_wempty",
                                            app=APP_CODEX,
                                            category="空日期目录",
                                            title=f"{date_name} / {task_name} / {sub_name}\\{entry} (空)",
                                            path=ep,
                                            risk=RISK_REVIEW,
                                            reason="过程目录下的空子目录，按保守策略供手动审查。",
                                            recommended=False,
                                            precomputed=(sz, fc, mtime, has_d),
                                            extra_tags=["空目录", f"{sub_name}目录"],
                                            source_rule="codex_work_empty_subdir",
                                        )
                                        if it:
                                            items.append(it)
                                    else:
                                        # 普通过程文件（如预览图、备份、临时数据）
                                        it = _build_item(
                                            prefix="cdx_work",
                                            app=APP_CODEX,
                                            category="过程性文件",
                                            title=f"{date_name} / {task_name} / {sub_name}\\{entry}",
                                            path=ep,
                                            risk=RISK_REVIEW,
                                            reason="Codex 对话过程目录中的中间产物（非 outputs 交付物），请确认无保留价值后再清理。",
                                            precomputed=(sz, fc, mtime, has_d),
                                            extra_tags=["日期命名", f"{sub_name}目录"],
                                            source_rule="codex_work_artifact",
                                        )
                                        if it:
                                            items.append(it)
                        except OSError:
                            pass
        except OSError:
            pass

    # 4. %TEMP% 中 Codex 相关临时文件 (codex-artifact-session-*, Q*.tmp)
    if os.path.isdir(env.temp):
        try:
            q_files = []
            for name in sorted(os.listdir(env.temp)):
                low = name.lower()
                full = os.path.join(env.temp, name)
                if is_reparse_point(full):
                    continue
                if low.startswith("codex-") or low.startswith("openai-"):
                    sz, fc, mtime, has_d = _dir_stats(full)
                    is_old = mtime <= cutoff
                    it = _build_item(
                        prefix="cdx_temp",
                        app=APP_CODEX,
                        category="系统临时残留",
                        title=f"系统临时目录残留 ({name})",
                        path=full,
                        risk=RISK_SAFE if is_old else RISK_REVIEW,
                        reason="Codex 会话在 %TEMP% 中生成的临时目录。" if is_old else f"近 {config.retention_days} 天内生成的临时项，保守审查。",
                        recommended=is_old,
                        precomputed=(sz, fc, mtime, has_d),
                        extra_tags=["TEMP"],
                        source_rule="codex_system_temp",
                    )
                    if it:
                        items.append(it)
                elif name.startswith("Q") and low.endswith(".tmp") and os.path.isfile(full):
                    q_files.append(full)
            for qf in q_files[:200]:
                sz, fc, mtime, has_d = _dir_stats(qf)
                if mtime <= cutoff:
                    it = _build_item(
                        prefix="cdx_qtmp",
                        app=APP_CODEX,
                        category="系统临时残留",
                        title=f"Codex 遗留临时文件 ({os.path.basename(qf)})",
                        path=qf,
                        risk=RISK_SAFE,
                        reason="已知 Codex/Rust 临时文件 Q*.tmp（超过保留期）。",
                        recommended=True,
                        precomputed=(sz, fc, mtime, has_d),
                        extra_tags=["TEMP", "Q*.tmp"],
                        source_rule="codex_q_tmp",
                    )
                    if it:
                        items.append(it)
        except OSError:
            pass

    return items


def scan_antigravity_items(
    env: EnvironmentPaths,
    policy: SafetyPolicy,
    meta: MetadataStore,
    config: CleanerConfig,
    is_running: bool,
) -> list[CleanupItem]:
    items: list[CleanupItem] = []
    now = time.time()
    cutoff = now - max(0, config.retention_days) * 86400
    active_ids = policy.active_conversation_ids

    # 1. Roaming\Antigravity 网页缓存
    ag_roaming = os.path.join(env.appdata, "Antigravity")
    if os.path.isdir(ag_roaming):
        for sub, desc in ELECTRON_SAFE_CACHE_SUBDIRS:
            cand = os.path.join(ag_roaming, sub)
            if os.path.isdir(cand):
                it = _build_item(
                    prefix="ag_cache",
                    app=APP_ANTIGRAVITY,
                    category="网页/GPU缓存",
                    title=f"Antigravity 主窗口 {sub}",
                    path=cand,
                    risk=RISK_SAFE,
                    reason=f"{desc}。不触碰登录态与对话记录。",
                    recommended=True,
                    app_running=is_running,
                    source_rule="antigravity_electron_cache",
                )
                if it and it.size_bytes > 0:
                    items.append(it)

        # Partitions\hub-browser-*\Cache 等
        parts_dir = os.path.join(ag_roaming, "Partitions")
        if os.path.isdir(parts_dir):
            try:
                for pname in sorted(os.listdir(parts_dir)):
                    pdir = os.path.join(parts_dir, pname)
                    if not os.path.isdir(pdir):
                        continue
                    for sub, desc in ELECTRON_SAFE_CACHE_SUBDIRS:
                        cand = os.path.join(pdir, sub)
                        if os.path.isdir(cand):
                            it = _build_item(
                                prefix="ag_pcache",
                                app=APP_ANTIGRAVITY,
                                category="网页/GPU缓存",
                                title=f"内置浏览器 ({pname}) {sub}",
                                path=cand,
                                risk=RISK_SAFE,
                                reason=f"{desc}。不删除浏览器 Local Storage / Cookie / IndexedDB。",
                                recommended=True,
                                app_running=is_running,
                                source_rule="antigravity_partition_cache",
                            )
                            if it and it.size_bytes > 0:
                                items.append(it)
            except OSError:
                pass

        # IndexedDB 本地随机端口历史库（审查）
        idb_root = os.path.join(ag_roaming, "IndexedDB")
        if os.path.isdir(idb_root):
            try:
                old_local = []
                total_sz = 0
                total_fc = 0
                newest = 0.0
                for name in sorted(os.listdir(idb_root)):
                    if re.match(r"^https?_127\.0\.0\.1_\d+\.indexeddb\.leveldb$", name.lower()):
                        full = os.path.join(idb_root, name)
                        sz, fc, mtime, _ = _dir_stats(full)
                        if mtime <= cutoff:
                            old_local.append(full)
                            total_sz += sz
                            total_fc += fc
                            newest = max(newest, mtime)
                if old_local:
                    # 逐个加入审查项或按超过阈值列示（避免刷屏，只展示前 15 个或总项提示，这里逐个列若数量<=25）
                    for fp in old_local[:20]:
                        it = _build_item(
                            prefix="ag_idb",
                            app=APP_ANTIGRAVITY,
                            category="隐藏与临时文件",
                            title=f"旧本地端口 IndexedDB ({os.path.basename(fp)})",
                            path=fp,
                            risk=RISK_REVIEW,
                            reason="Antigravity 历史随机本地端口留下的 IndexedDB 状态库，通常可清理，默认不勾选。",
                            app_running=is_running,
                            extra_tags=["旧端口残留"],
                            source_rule="antigravity_old_indexeddb",
                        )
                        if it:
                            items.append(it)
            except OSError:
                pass

        # logs
        ag_logs = os.path.join(ag_roaming, "logs")
        if os.path.isdir(ag_logs):
            sz, fc, mtime, has_d = _dir_stats(ag_logs)
            if fc > 0:
                is_old = mtime <= cutoff
                it = _build_item(
                    prefix="ag_logs",
                    app=APP_ANTIGRAVITY,
                    category="日志与崩溃报告",
                    title="Antigravity 应用日志 (Roaming\\logs)",
                    path=ag_logs,
                    risk=RISK_SAFE if is_old else RISK_REVIEW,
                    reason="客户端运行日志，不含对话记录。" if is_old else f"包含近 {config.retention_days} 天内的日志。",
                    recommended=is_old,
                    app_running=is_running,
                    precomputed=(sz, fc, mtime, has_d),
                    extra_tags=["日志"],
                    source_rule="antigravity_logs",
                )
                if it:
                    items.append(it)

    # 2. 更新器残留与 staging
    ag_updater = os.path.join(env.localappdata, "antigravity-updater")
    if os.path.isdir(ag_updater) and not is_dir_empty(ag_updater):
        it = _build_item(
            prefix="ag_upd",
            app=APP_ANTIGRAVITY,
            category="安装包/更新残留",
            title="Antigravity 更新安装包缓存 (antigravity-updater)",
            path=ag_updater,
            risk=RISK_SAFE,
            reason="软件自动更新下载的安装包与 pending 目录，不影响已安装程序和任何对话。",
            recommended=True,
            app_running=is_running,
            source_rule="antigravity_updater",
        )
        if it:
            items.append(it)

    ag_staging = os.path.join(env.localappdata, "Antigravity", "staging")
    if os.path.isdir(ag_staging) and not is_dir_empty(ag_staging):
        sz, fc, mtime, has_d = _dir_stats(ag_staging)
        is_old = mtime <= cutoff
        it = _build_item(
            prefix="ag_stg",
            app=APP_ANTIGRAVITY,
            category="安装包/更新残留",
            title="Antigravity 更新暂存目录 (Local\\Antigravity\\staging)",
            path=ag_staging,
            risk=RISK_SAFE if is_old else RISK_REVIEW,
            reason="更新期间暂存的可执行文件。" if is_old else f"近 {config.retention_days} 天内更新过，若刚刚完成升级重启后再清理。",
            recommended=is_old and not is_running,
            app_running=is_running,
            precomputed=(sz, fc, mtime, has_d),
            source_rule="antigravity_staging",
        )
        if it:
            items.append(it)

    # 3. ~/.gemini/antigravity/crashes, cache, scratch, brain/*/scratch, brain/*/browser_sandbox
    ag_home = os.path.join(env.home, ".gemini", "antigravity")
    for sub_name, cat, desc in [
        ("crashes", "日志与崩溃报告", "客户端崩溃转储目录"),
        ("cache", "网页/GPU缓存", "Antigravity 本地轻缓存"),
    ]:
        cand = os.path.join(ag_home, sub_name)
        if os.path.isdir(cand) and not is_dir_empty(cand):
            sz, fc, mtime, has_d = _dir_stats(cand)
            is_old = mtime <= cutoff
            it = _build_item(
                prefix="ag_sub",
                app=APP_ANTIGRAVITY,
                category=cat,
                title=f"Antigravity {sub_name}",
                path=cand,
                risk=RISK_SAFE if is_old else RISK_REVIEW,
                reason=f"{desc}，不含对话记录。",
                recommended=is_old and sub_name == "crashes",
                precomputed=(sz, fc, mtime, has_d),
                source_rule=f"antigravity_{sub_name}",
            )
            if it:
                items.append(it)

    # 全局 scratch 目录 (~/.gemini/antigravity/scratch)
    g_scratch = os.path.join(ag_home, "scratch")
    if os.path.isdir(g_scratch):
        try:
            for name in sorted(os.listdir(g_scratch)):
                full = os.path.join(g_scratch, name)
                if is_reparse_point(full):
                    continue
                if os.path.isdir(full):
                    # 若内含 .venv，单独拆出来提示
                    venv = os.path.join(full, ".venv")
                    if os.path.isdir(venv) and not is_reparse_point(venv):
                        it = _build_item(
                            prefix="ag_gvenv",
                            app=APP_ANTIGRAVITY,
                            category="过程性文件",
                            title=f"Antigravity 临时工程虚拟环境 ({name}\\.venv)",
                            path=venv,
                            risk=RISK_REVIEW,
                            reason="临时 scratch 工程的 Python 虚拟环境，可重建，不影响 output 里的最终成果文件。",
                            extra_tags=["虚拟环境", "可重建"],
                            source_rule="antigravity_global_scratch_venv",
                        )
                        if it:
                            items.append(it)
                    it = _build_item(
                        prefix="ag_gscr",
                        app=APP_ANTIGRAVITY,
                        category="过程性文件",
                        title=f"Antigravity 临时工作区 ({name})",
                        path=full,
                        risk=RISK_REVIEW,
                        reason="全局 scratch 目录下的临时项目或文件。若其中含有未备份的最终成果，请先移走或仅清理其 .venv。",
                        extra_warnings=["可能包含临时项目成果，请先点击「浏览」核查！"],
                        source_rule="antigravity_global_scratch",
                    )
                    if it:
                        items.append(it)
                elif os.path.isfile(full):
                    it = _build_item(
                        prefix="ag_gscrf",
                        app=APP_ANTIGRAVITY,
                        category="过程脚本" if is_script_file(full) else "过程性文件",
                        title=f"Antigravity 临时文件 ({name})",
                        path=full,
                        risk=RISK_REVIEW,
                        reason="全局 scratch 目录下的临时文件/安装包/脚本，默认不勾选。",
                        source_rule="antigravity_global_scratch_file",
                    )
                    if it:
                        items.append(it)
        except OSError:
            pass

    # brain/<uuid>/scratch & browser_sandbox（严格保护活跃会话、根目录交付 .md 及 .system_generated/logs/*.jsonl！）
    brain_root = os.path.join(ag_home, "brain")
    if os.path.isdir(brain_root):
        try:
            for cid in sorted(os.listdir(brain_root)):
                cdir = os.path.join(brain_root, cid)
                if not os.path.isdir(cdir) or is_reparse_point(cdir):
                    continue
                if cid.lower() == "tempmediastorage":
                    if not is_dir_empty(cdir):
                        it = _build_item(
                            prefix="ag_tms",
                            app=APP_ANTIGRAVITY,
                            category="网页/GPU缓存",
                            title="Antigravity 临时媒体缓存 (tempmediaStorage)",
                            path=cdir,
                            risk=RISK_SAFE,
                            reason="临时上传/预览媒体缓存。",
                            recommended=False,
                            source_rule="antigravity_temp_media",
                        )
                        if it:
                            items.append(it)
                    continue

                if cid.lower() in active_ids:
                    # 活跃会话绝不列入清理清单
                    continue

                s_title = meta.get_antigravity_title(cid) or cid[:8]
                # scratch/
                scr = os.path.join(cdir, "scratch")
                if os.path.isdir(scr) and not is_reparse_point(scr):
                    sz, fc, mtime, has_d = _dir_stats(scr)
                    if fc > 0:
                        recent_warn = ["近 {} 天内有修改，请确认对应任务已结束".format(config.retention_days)] if mtime > cutoff else []
                        it = _build_item(
                            prefix="ag_bscr",
                            app=APP_ANTIGRAVITY,
                            category="过程性文件",
                            title=f"对话过程目录 scratch · {s_title[:36]}",
                            path=scr,
                            risk=RISK_REVIEW,
                            reason="该历史对话的 scratch 过程性暂存目录（含中间脚本/构建包/下载包）。根目录交付文档与对话日志均受保护不会被清理。",
                            session_id=cid,
                            session_title=s_title,
                            precomputed=(sz, fc, mtime, has_d),
                            extra_tags=["过程目录"] + (["近期修改"] if mtime > cutoff else []),
                            extra_warnings=recent_warn,
                            source_rule="antigravity_brain_scratch",
                        )
                        if it:
                            items.append(it)

                # browser_sandbox/
                bs = os.path.join(cdir, "browser_sandbox")
                if os.path.isdir(bs) and not is_reparse_point(bs):
                    sz, fc, mtime, has_d = _dir_stats(bs)
                    if fc > 0:
                        recent_warn = ["近 {} 天内有修改".format(config.retention_days)] if mtime > cutoff else []
                        it = _build_item(
                            prefix="ag_bbs",
                            app=APP_ANTIGRAVITY,
                            category="过程性文件",
                            title=f"浏览器自动化缓存 · {s_title[:36]}",
                            path=bs,
                            risk=RISK_REVIEW,
                            reason="浏览器子代理操作留下的截图/临时输出，不影响对话记录与文字结论。",
                            session_id=cid,
                            session_title=s_title,
                            precomputed=(sz, fc, mtime, has_d),
                            extra_tags=["浏览器截图"] + (["近期修改"] if mtime > cutoff else []),
                            extra_warnings=recent_warn,
                            source_rule="antigravity_brain_browser_sandbox",
                        )
                        if it:
                            items.append(it)

                # .system_generated/logs 中仅统计非文本历史媒体图片（绝不把 logs 目录或 jsonl 纳入删除！）
                logs_dir = os.path.join(cdir, ".system_generated", "logs")
                if os.path.isdir(logs_dir) and not is_reparse_point(logs_dir):
                    img_sz = 0
                    img_cnt = 0
                    img_newest = 0.0
                    try:
                        for r, d, fs in os.walk(long_path(logs_dir), followlinks=False):
                            for fn in fs:
                                ext = Path(fn).suffix.lower()
                                if ext in (".jpg", ".jpeg", ".png", ".webp"):
                                    fp = os.path.join(r, fn)
                                    try:
                                        st = os.lstat(fp)
                                        img_sz += st.st_size
                                        img_cnt += 1
                                        img_newest = max(img_newest, st.st_mtime)
                                    except OSError:
                                        pass
                    except OSError:
                        pass
                    if img_sz >= 5 * 1024 * 1024:
                        # 仅提示用户在浏览器里查看，不生成整目录删除项（保护 jsonl）
                        items.append(
                            CleanupItem(
                                id=_make_id("ag_logimg_info", logs_dir),
                                app=APP_ANTIGRAVITY,
                                category="对话媒体提示（保护中）",
                                title=f"历史日志附图 ({img_cnt} 张图片) · {s_title[:32]}",
                                path=logs_dir,
                                risk=RISK_PROTECTED,
                                reason="logs 目录内含 transcript.jsonl 对话记录，已整目录加锁保护。若需释放图片空间，请点击「浏览」单独查看并核查图片文件。",
                                size_bytes=img_sz,
                                file_count=img_cnt,
                                is_dir=True,
                                mtime=img_newest,
                                mtime_str=_fmt_mtime(img_newest),
                                session_id=cid,
                                session_title=s_title,
                                recommended=False,
                                tags=["只读提示", "含图片"],
                                drive=get_drive(logs_dir),
                                source_rule="antigravity_log_media_notice",
                            )
                        )
        except OSError:
            pass

    return items


def scan_dsh_items(
    env: EnvironmentPaths,
    policy: SafetyPolicy,
    meta: MetadataStore,
    config: CleanerConfig,
    is_running: bool,
) -> list[CleanupItem]:
    items: list[CleanupItem] = []
    now = time.time()
    cutoff = now - max(0, config.retention_days) * 86400

    # 1. D 盘 (或其他安装位置) 更新残留 D:\DeepSeek Harness.new-{GUID}
    active_dsh, leftover_dsh = env.dsh_install_dirs()
    active_vers = [_read_version_text(d) for d in active_dsh if _read_version_text(d)]
    active_ver_str = active_vers[0] if active_vers else ""
    for ld in leftover_dsh:
        lver = _read_version_text(ld)
        ver_note = f"旧版本 {lver}，当前活跃版本 {active_ver_str}" if (lver and active_ver_str) else "更新中断残留目录"
        it = _build_item(
            prefix="dsh_new",
            app=APP_DSH,
            category="安装包/更新残留",
            title=f"DeepSeek Harness 更新残留 ({os.path.basename(ld)})",
            path=ld,
            risk=RISK_REVIEW,
            reason=f"检测到 {ver_note}。确认当前桌面的 DeepSeek Harness 可正常启动后，可放心移至回收站/隔离区释放约 1 GB 空间。",
            app_running=is_running,
            extra_tags=["D盘残留", "旧版本"],
            source_rule="dsh_update_leftover_dir",
        )
        if it:
            items.append(it)

    # 2. 更新器缓存
    dsh_upd = os.path.join(env.localappdata, "@deepseek-aidsh-desktop-updater")
    if os.path.isdir(dsh_upd) and not is_dir_empty(dsh_upd):
        it = _build_item(
            prefix="dsh_upd",
            app=APP_DSH,
            category="安装包/更新残留",
            title="DeepSeek Harness 更新包缓存 (dsh-desktop-updater)",
            path=dsh_upd,
            risk=RISK_SAFE,
            reason="官方 GitHub Issue 已知的更新器安装包残留目录（installer.exe / pending），可安全清理。",
            recommended=True,
            app_running=is_running,
            source_rule="dsh_updater_cache",
        )
        if it:
            items.append(it)

    # 3. Roaming\@deepseek-ai\dsh-desktop Electron 缓存
    dsh_roaming = os.path.join(env.appdata, "@deepseek-ai", "dsh-desktop")
    if os.path.isdir(dsh_roaming):
        for sub, desc in ELECTRON_SAFE_CACHE_SUBDIRS:
            cand = os.path.join(dsh_roaming, sub)
            if os.path.isdir(cand):
                it = _build_item(
                    prefix="dsh_cache",
                    app=APP_DSH,
                    category="网页/GPU缓存",
                    title=f"DeepSeek Harness {sub}",
                    path=cand,
                    risk=RISK_SAFE,
                    reason=f"{desc}。不触碰 Local Storage / Partitions / 对话记录。",
                    recommended=True,
                    app_running=is_running,
                    source_rule="dsh_electron_cache",
                )
                if it and it.size_bytes > 0:
                    items.append(it)

        dsh_logs = os.path.join(dsh_roaming, "logs")
        if os.path.isdir(dsh_logs) and not is_dir_empty(dsh_logs):
            sz, fc, mtime, has_d = _dir_stats(dsh_logs)
            is_old = mtime <= cutoff
            it = _build_item(
                prefix="dsh_logs",
                app=APP_DSH,
                category="日志与崩溃报告",
                title="DeepSeek Harness 日志",
                path=dsh_logs,
                risk=RISK_SAFE if is_old else RISK_REVIEW,
                reason="客户端诊断日志。",
                recommended=is_old,
                precomputed=(sz, fc, mtime, has_d),
                extra_tags=["日志"],
                source_rule="dsh_logs",
            )
            if it:
                items.append(it)

    # 4. ~/.dsh 内可审查缓存（绝不碰 sessions / attachments / dsh-runtimes / skills！）
    dot_dsh = os.path.join(env.home, ".dsh")
    dsh_caches = [
        (os.path.join(dot_dsh, "cache", "attachments", "request-images"), "DSH 请求图片缓存 (request-images)", "发送请求时生成的缩放图片缓存，不影响原始附件目录 attachments/。"),
        (os.path.join(dot_dsh, "dsh-market", "catalog-served", "v1"), "DSH 插件市场目录缓存", "在线市场目录快照缓存，联网可重新拉取。"),
        (os.path.join(dot_dsh, "profiles", "desktop", "cache"), "DSH Desktop Profile 缓存", "插件市场列表 JSON 缓存，可重新拉取。"),
        (os.path.join(dot_dsh, "profiles", "desktop", ".dsh-market"), "DSH 隐藏市场缓存 (.dsh-market)", "隐藏的插件市场元数据缓存。"),
    ]
    for path, title, reason in dsh_caches:
        if os.path.isdir(path) and not is_dir_empty(path):
            it = _build_item(
                prefix="dsh_rcache",
                app=APP_DSH,
                category="大型缓存",
                title=title,
                path=path,
                risk=RISK_REVIEW,
                reason=reason,
                app_running=is_running,
                source_rule="dsh_internal_cache",
            )
            if it and it.size_bytes > 0:
                items.append(it)

    # 5. %TEMP%\dsh-spill-*
    if os.path.isdir(env.temp):
        try:
            for name in sorted(os.listdir(env.temp)):
                low = name.lower()
                if low.startswith("dsh-spill-") or low.startswith("dsh-") or low.startswith("deepseek-harness"):
                    full = os.path.join(env.temp, name)
                    if is_reparse_point(full):
                        continue
                    sz, fc, mtime, has_d = _dir_stats(full)
                    is_old = mtime <= cutoff
                    it = _build_item(
                        prefix="dsh_temp",
                        app=APP_DSH,
                        category="系统临时残留",
                        title=f"DSH 系统临时残留 ({name})",
                        path=full,
                        risk=RISK_SAFE if is_old else RISK_REVIEW,
                        reason="DeepSeek Harness 在 %TEMP% 中生成的溢出临时文件。" if is_old else f"近 {config.retention_days} 天内生成，保守审查。",
                        recommended=is_old,
                        precomputed=(sz, fc, mtime, has_d),
                        extra_tags=["TEMP"],
                        source_rule="dsh_system_temp",
                    )
                    if it:
                        items.append(it)
        except OSError:
            pass

    # 6. 可选：DSH 壁纸引擎缓存
    if config.include_optional_related:
        we_cache = os.path.join(env.home, ".dsh-wallpaper-engine", "cache")
        if os.path.isdir(we_cache) and not is_dir_empty(we_cache):
            it = _build_item(
                prefix="dsh_we",
                app=APP_DSH,
                category="关联插件缓存",
                title="DSH 壁纸引擎帧缓存 (.dsh-wallpaper-engine\\cache)",
                path=we_cache,
                risk=RISK_REVIEW,
                reason="壁纸引擎抽取的预览帧缓存，不影响壁纸原文件与配置。",
                source_rule="dsh_wallpaper_cache",
            )
            if it:
                items.append(it)

    return items


def scan_related_items(
    env: EnvironmentPaths,
    policy: SafetyPolicy,
    config: CleanerConfig,
) -> list[CleanupItem]:
    items: list[CleanupItem] = []
    if not config.include_optional_related:
        return items
    cutoff = time.time() - max(0, config.retention_days) * 86400

    # CC Switch 历史技能备份（非常占文件数，常用于管理三款软件的共享 skills）
    cc_sb = os.path.join(env.home, ".cc-switch", "skill-backups")
    if os.path.isdir(cc_sb) and not is_dir_empty(cc_sb):
        it = _build_item(
            prefix="rel_ccsb",
            app=APP_SYSTEM,
            category="关联工具备份",
            title="CC Switch 历史技能备份 (skill-backups)",
            path=cc_sb,
            risk=RISK_REVIEW,
            reason="管理三款软件技能时留下的历史备份快照（通常含数万个小文件）。建议在确认当前技能正常后，按需仅保留最新一份。",
            extra_tags=["可选关联", "大量小文件"],
            source_rule="cc_switch_skill_backups",
        )
        if it:
            items.append(it)

    cc_logs = os.path.join(env.home, ".cc-switch", "logs")
    if os.path.isdir(cc_logs) and not is_dir_empty(cc_logs):
        sz, fc, mtime, has_d = _dir_stats(cc_logs)
        if mtime <= cutoff:
            it = _build_item(
                prefix="rel_cclogs",
                app=APP_SYSTEM,
                category="日志与崩溃报告",
                title="CC Switch 旧日志 (.cc-switch\\logs)",
                path=cc_logs,
                risk=RISK_REVIEW,
                reason="关联工具 CC Switch 的历史运行日志。",
                precomputed=(sz, fc, mtime, has_d),
                extra_tags=["可选关联", "日志"],
                source_rule="cc_switch_logs",
            )
            if it:
                items.append(it)

    return items
