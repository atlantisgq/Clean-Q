"""核心安全保护引擎。

原则：
1. 对话历史、数据库、认证凭据、核心配置、最终交付物（outputs / 根目录 Markdown 等）硬编码锁定为不可删除。
2. 拒绝根目录、系统目录、符号链接 / NTFS Junction（防止跨界删除真实数据）。
3. 拒绝包含任何受保护子项的父目录（先检查后放行）。
4. 敏感凭据/二进制数据库文件禁止在 UI 预览正文内容。
5. 提供活跃进程检测（仅提醒，不强制杀进程）。
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None

from .models import APP_ANTIGRAVITY, APP_CODEX, APP_DSH, APP_SYSTEM, RISK_PROTECTED, RISK_REVIEW, RISK_SAFE


FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4
FILE_ATTRIBUTE_REPARSE_POINT = 0x400

DATE_PATTERN = re.compile(
    r"(?<!\d)(20\d{2}[-_]?(?:0[1-9]|1[0-2])[-_]?(?:0[1-9]|[12]\d|3[01]))(?!\d)"
)
UUID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
SCRIPT_EXTS = {
    ".py", ".pyw", ".ps1", ".psm1", ".cmd", ".bat", ".sh", ".bash", ".zsh",
    ".js", ".mjs", ".cjs", ".ts", ".vbs", ".ahk",
}
DELIVERABLE_EXTS = {
    ".docx", ".doc", ".pdf", ".pptx", ".ppt", ".xlsx", ".xls", ".csv",
    ".epub", ".rtf", ".odt", ".ods", ".odp",
}
SENSITIVE_FILENAMES = {
    "auth.json", "auth.json.lock", "auth.lock", ".credentials.yaml",
    "credentials.yaml", "credentials.json", "cookies", "cookies-journal",
    "login data", "login data-journal", "web data", "local state",
    "cap_sid", "config.toml", "installation_id", ".anonymous-user-id",
    "antigravity_state.pbtxt", "agyhub_summaries_proto.pb",
    ".gitconfig", ".bash_history", "ntuser.dat",
}
SENSITIVE_KEYWORDS = (
    "credential", "secret", "token", "password", "passwd", "api_key", "apikey",
    "private_key", "auth.", "cookie", "session_key",
)
BINARY_NO_PREVIEW_EXTS = {
    ".exe", ".dll", ".pyd", ".so", ".dylib", ".bin", ".pak", ".dat",
    ".sqlite", ".sqlite-wal", ".sqlite-shm", ".db", ".db-wal", ".db-shm",
    ".pb", ".pbtxt", ".pth", ".pt", ".ckpt", ".onnx", ".safetensors",
    ".zip", ".7z", ".rar", ".tar", ".gz", ".xz", ".msix", ".appx", ".apk",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".mp4", ".webm",
    ".mp3", ".wav", ".pdf", ".docx", ".doc", ".pptx", ".xlsx", ".obj", ".pack",
}


def norm_path(p: str | os.PathLike[str]) -> str:
    """规范化绝对路径（移除 Windows 扩展长度前缀便于策略匹配）。"""
    raw = os.fspath(p)
    if raw.startswith("\\\\?\\UNC\\"):
        raw = "\\\\" + raw[8:]
    elif raw.startswith("\\\\?\\"):
        raw = raw[4:]
    return os.path.normpath(os.path.abspath(raw))


def norm_key(p: str | os.PathLike[str]) -> str:
    """用于 Windows 不区分大小写的路径比较键。"""
    return os.path.normcase(norm_path(p))


def long_path(p: str | os.PathLike[str]) -> str:
    """为可能超过 MAX_PATH 的底层 IO 添加 \\\\?\\ 前缀。"""
    n = norm_path(p)
    if os.name != "nt":
        return n
    if len(n) >= 240 and not n.startswith("\\\\?\\"):
        if n.startswith("\\\\"):
            return "\\\\?\\UNC\\" + n[2:]
        return "\\\\?\\" + n
    return n


def is_subpath(child: str, parent: str) -> bool:
    """判断 child 是否等于或位于 parent 之下（不区分 Windows 大小写）。"""
    c = norm_key(child).rstrip("\\/")
    p = norm_key(parent).rstrip("\\/")
    if c == p:
        return True
    sep = os.sep
    return c.startswith(p + sep)


def get_drive(p: str | os.PathLike[str]) -> str:
    d, _ = os.path.splitdrive(norm_path(p))
    return d.upper() if d else ""


def is_reparse_point(p: str | os.PathLike[str]) -> bool:
    try:
        st = os.lstat(long_path(p))
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
            return True
        return stat.S_ISLNK(st.st_mode)
    except OSError:
        return False


def is_hidden_entry(p: str | os.PathLike[str]) -> bool:
    path = Path(norm_path(p))
    if path.name.startswith(".") and path.name not in (".", ".."):
        return True
    try:
        st = os.lstat(long_path(path))
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM))
    except OSError:
        return False


def is_date_named(name: str) -> bool:
    return bool(DATE_PATTERN.search(name))


def is_script_file(p: str | os.PathLike[str]) -> bool:
    return Path(p).suffix.lower() in SCRIPT_EXTS


def is_deliverable_file(p: str | os.PathLike[str]) -> bool:
    return Path(p).suffix.lower() in DELIVERABLE_EXTS


def is_sensitive_file(p: str | os.PathLike[str]) -> bool:
    name = Path(p).name.lower()
    if name in SENSITIVE_FILENAMES:
        return True
    if name.startswith(".env"):
        return True
    if any(k in name for k in SENSITIVE_KEYWORDS):
        return True
    return False


def is_binary_no_preview(p: str | os.PathLike[str]) -> bool:
    return Path(p).suffix.lower() in BINARY_NO_PREVIEW_EXTS


def detect_app_from_path(p: str | os.PathLike[str], env: "EnvironmentPaths | None" = None) -> str:
    pk = norm_key(p)
    if env:
        for root in env.codex_all_roots():
            if is_subpath(pk, root):
                return APP_CODEX
        for root in env.antigravity_all_roots():
            if is_subpath(pk, root):
                return APP_ANTIGRAVITY
        for root in env.dsh_all_roots():
            if is_subpath(pk, root):
                return APP_DSH
    low = pk.lower()
    if any(k in low for k in (".codex", "openai.codex", "\\codex", "\\openai\\", "chatgpt-updater")):
        return APP_CODEX
    if any(k in low for k in (".gemini", "antigravity")):
        return APP_ANTIGRAVITY
    if any(k in low for k in (".dsh", "deepseek-harness", "deepseek harness", "@deepseek-ai")):
        return APP_DSH
    return APP_SYSTEM


@dataclass
class EnvironmentPaths:
    home: str
    appdata: str
    localappdata: str
    documents: str
    desktop: str
    temp: str
    d_drive: str = "D:\\"
    workspace_dir: str = ""

    @classmethod
    def from_system(cls, workspace_dir: str = "") -> "EnvironmentPaths":
        home = norm_path(os.environ.get("USERPROFILE") or str(Path.home()))
        appdata = norm_path(os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming"))
        localappdata = norm_path(os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local"))
        documents = norm_path(os.path.join(home, "Documents"))
        desktop = norm_path(os.path.join(home, "Desktop"))
        temp = norm_path(os.environ.get("TEMP") or os.path.join(localappdata, "Temp"))
        d_drive = "D:\\" if os.path.exists("D:\\") else ""
        return cls(
            home=home,
            appdata=appdata,
            localappdata=localappdata,
            documents=documents,
            desktop=desktop,
            temp=temp,
            d_drive=d_drive,
            workspace_dir=norm_path(workspace_dir) if workspace_dir else "",
        )

    def codex_packages(self) -> list[str]:
        pkgs_root = os.path.join(self.localappdata, "Packages")
        if not os.path.isdir(pkgs_root):
            return []
        res = []
        try:
            for name in sorted(os.listdir(pkgs_root)):
                low = name.lower()
                if "openai.codex" in low or "openai.chatgpt" in low:
                    full = os.path.join(pkgs_root, name)
                    if os.path.isdir(full):
                        res.append(norm_path(full))
        except OSError:
            pass
        return res

    def codex_main_package(self) -> str | None:
        for p in self.codex_packages():
            base = os.path.basename(p).lower()
            if (base.startswith("openai.codex_") or base.startswith("openai.chatgpt-desktop_")) and "primaryruntime" not in base:
                return p
        return None

    def dsh_install_dirs(self) -> tuple[list[str], list[str]]:
        """返回 (活跃安装目录列表, 更新残留 .new-{GUID} / .old 目录列表)。"""
        active: list[str] = []
        leftovers: list[str] = []
        candidates_parents = []
        if self.d_drive and os.path.isdir(self.d_drive):
            candidates_parents.append(self.d_drive)
        candidates_parents.append(os.path.join(self.localappdata, "Programs"))
        for parent in candidates_parents:
            if not os.path.isdir(parent):
                continue
            try:
                for name in sorted(os.listdir(parent)):
                    low = name.lower()
                    full = norm_path(os.path.join(parent, name))
                    if not os.path.isdir(full):
                        continue
                    if low == "deepseek harness" or low == "deepseek-harness":
                        active.append(full)
                    elif low.startswith("deepseek harness.new-") or low.startswith("deepseek harness.old"):
                        leftovers.append(full)
            except OSError:
                pass
        return active, leftovers

    def codex_all_roots(self) -> list[str]:
        roots = [
            os.path.join(self.home, ".codex"),
            os.path.join(self.documents, "Codex"),
            os.path.join(self.appdata, "Codex"),
            os.path.join(self.localappdata, "OpenAI"),
            os.path.join(self.desktop, "chatgpt-updater"),
        ]
        roots.extend(self.codex_packages())
        return [norm_path(r) for r in roots]

    def antigravity_all_roots(self) -> list[str]:
        return [norm_path(r) for r in (
            os.path.join(self.home, ".gemini"),
            os.path.join(self.appdata, "Antigravity"),
            os.path.join(self.appdata, "antigravity-hans"),
            os.path.join(self.localappdata, "Antigravity"),
            os.path.join(self.localappdata, "antigravity-updater"),
            os.path.join(self.localappdata, "Programs", "Antigravity"),
        )]

    def dsh_all_roots(self) -> list[str]:
        active, leftovers = self.dsh_install_dirs()
        roots = [
            os.path.join(self.home, ".dsh"),
            os.path.join(self.home, ".dsh-wallpaper-engine"),
            os.path.join(self.documents, "deepseek-harness"),
            os.path.join(self.appdata, "@deepseek-ai"),
            os.path.join(self.localappdata, "@deepseek-aidsh-desktop-updater"),
        ]
        roots.extend(active)
        roots.extend(leftovers)
        return [norm_path(r) for r in roots]


def detect_running_apps() -> dict[str, list[str]]:
    """只读检测三款软件是否正在运行（绝不终止进程）。"""
    running: dict[str, list[str]] = {
        APP_CODEX: [],
        APP_ANTIGRAVITY: [],
        APP_DSH: [],
    }
    if psutil is None:
        return running
    seen: dict[str, set[str]] = {k: set() for k in running}
    try:
        for proc in psutil.process_iter(["name", "exe"]):
            try:
                name = (proc.info.get("name") or "").strip()
                exe = (proc.info.get("exe") or "").strip()
                low_n = name.lower()
                low_e = exe.lower()
                if any(k in low_n for k in ("chatgpt", "codex")) or "openai.codex" in low_e:
                    if "codex-windows-sandbox-service" in low_n:
                        continue
                    seen[APP_CODEX].add(name)
                if "antigravity" in low_n or "\\programs\\antigravity\\" in low_e:
                    seen[APP_ANTIGRAVITY].add(name)
                if "deepseek harness" in low_n or "dsh-desktop" in low_n or "\\deepseek harness\\" in low_e:
                    seen[APP_DSH].add(name)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
    except Exception:
        pass
    for k, s in seen.items():
        running[k] = sorted(s)
    return running


class SafetyPolicy:
    """硬编码保护锁与保守策略判定器。"""

    def __init__(self, env: EnvironmentPaths, active_conversation_ids: set[str] | None = None):
        self.env = env
        self.active_conversation_ids = {
            cid.lower() for cid in (active_conversation_ids or set()) if cid
        }
        cur_env_cid = os.environ.get("ANTIGRAVITY_CONVERSATION_ID", "").strip().lower()
        if cur_env_cid:
            self.active_conversation_ids.add(cur_env_cid)

        # 绝对禁止整目录删除的锚点目录（其内部允许特定安全子项被单独判定，但锚点本身及子项默认受保护）
        self.never_delete_roots: set[str] = {
            norm_key(p) for p in [
                "C:\\", "D:\\", "E:\\",
                "C:\\Windows", "C:\\Program Files", "C:\\Program Files (x86)", "C:\\ProgramData",
                env.home, env.appdata, env.localappdata, env.documents, env.desktop, env.temp,
                os.path.join(env.home, "AppData"),
                os.path.join(env.home, ".gemini"),
                os.path.join(env.home, ".gemini", "antigravity"),
                os.path.join(env.home, ".gemini", "antigravity", "brain"),
                os.path.join(env.home, ".gemini", "config"),
                os.path.join(env.home, ".codex"),
                os.path.join(env.documents, "Codex"),
                os.path.join(env.home, ".dsh"),
                os.path.join(env.home, ".dsh-wallpaper-engine"),
                os.path.join(env.documents, "deepseek-harness"),
                os.path.join(env.appdata, "Antigravity"),
                os.path.join(env.appdata, "Codex"),
                os.path.join(env.appdata, "@deepseek-ai"),
                os.path.join(env.appdata, "@deepseek-ai", "dsh-desktop"),
                os.path.join(env.localappdata, "Antigravity"),
                os.path.join(env.localappdata, "OpenAI"),
                os.path.join(env.localappdata, "OpenAI", "Codex"),
                os.path.join(env.localappdata, "Programs", "Antigravity"),
                os.path.join(env.home, ".cc-switch"),
            ]
        }
        if env.d_drive:
            self.never_delete_roots.add(norm_key(env.d_drive))
            user_name = os.path.basename(env.home.rstrip("\\/"))
            if user_name:
                self.never_delete_roots.add(norm_key(os.path.join(env.d_drive, user_name)))
        for pkg in env.codex_packages():
            self.never_delete_roots.add(norm_key(pkg))
            self.never_delete_roots.add(norm_key(os.path.join(pkg, "LocalCache")))
        active_dsh, _ = env.dsh_install_dirs()
        for d in active_dsh:
            self.never_delete_roots.add(norm_key(d))
        if env.workspace_dir:
            self.never_delete_roots.add(norm_key(env.workspace_dir))

        # 绝对受保护的子树（这些目录及其所有后代均禁止删除）
        self.protected_subtrees: list[tuple[str, str]] = [
            # Antigravity 对话、归档、注释、状态、配置、技能、核心程序
            (os.path.join(env.home, ".gemini", "antigravity", "conversations"), "Antigravity 全部对话记录"),
            (os.path.join(env.home, ".gemini", "antigravity", "conversations_archive"), "Antigravity 归档对话"),
            (os.path.join(env.home, ".gemini", "antigravity", "annotations"), "Antigravity 对话标注"),
            (os.path.join(env.home, ".gemini", "antigravity", "builtin"), "Antigravity 内置资源"),
            (os.path.join(env.home, ".gemini", "antigravity", "lib"), "Antigravity 核心库"),
            (os.path.join(env.home, ".gemini", "antigravity", "bin"), "Antigravity 运行二进制"),
            (os.path.join(env.home, ".gemini", "antigravity", "plugin_data"), "Antigravity 插件数据"),
            (os.path.join(env.home, ".gemini", "config"), "Antigravity 配置、技能与插件"),
            (os.path.join(env.localappdata, "Programs", "Antigravity"), "Antigravity 当前安装程序"),
            (os.path.join(env.localappdata, "Antigravity", "python"), "Antigravity 内置 Python 运行时"),
            (os.path.join(env.localappdata, "Antigravity", "bin"), "Antigravity CLI 程序"),
            (os.path.join(env.appdata, "antigravity-hans"), "Antigravity 汉化辅助配置"),
            (os.path.join(env.appdata, "Antigravity", "Local Storage"), "Antigravity 本地状态与登录信息"),
            (os.path.join(env.appdata, "Antigravity", "Session Storage"), "Antigravity 会话状态"),
            (os.path.join(env.appdata, "Antigravity", "Network"), "Antigravity 登录态与 Cookie"),
            # ChatGPT / Codex 对话、归档、计划、附件、认证、数据库、技能、运行时、用户更新脚本
            (os.path.join(env.home, ".codex", "sessions"), "Codex / ChatGPT 全部对话记录"),
            (os.path.join(env.home, ".codex", "archived_sessions"), "Codex / ChatGPT 归档对话"),
            (os.path.join(env.home, ".codex", "plans"), "Codex 计划文档"),
            (os.path.join(env.home, ".codex", "attachments"), "Codex 对话附件"),
            (os.path.join(env.home, ".codex", "dictation-history"), "Codex 语音听写历史"),
            (os.path.join(env.home, ".codex", "visualizations"), "Codex 对话可视化产物"),
            (os.path.join(env.home, ".codex", "skills"), "Codex 已安装技能"),
            (os.path.join(env.home, ".codex", "sqlite"), "Codex 本地数据库"),
            (os.path.join(env.home, ".codex", ".sandbox-bin"), "Codex 沙盒运行程序"),
            (os.path.join(env.home, ".codex", ".sandbox-secrets"), "Codex 沙盒密钥"),
            (os.path.join(env.home, ".codex", "plugins", ".plugin-appserver"), "Codex 插件核心服务"),
            (os.path.join(env.home, ".codex", "plugins", "data"), "Codex 插件数据"),
            (os.path.join(env.home, ".codex", "vendor_imports"), "Codex 内置技能仓库"),
            (os.path.join(env.localappdata, "OpenAI"), "OpenAI Codex 运行时与二进制"),
            (os.path.join(env.desktop, "chatgpt-updater"), "桌面手动更新脚本目录"),
            # DSH 会话、附件、归档、技能、运行时、配置、当前安装目录、默认工作区
            (os.path.join(env.home, ".dsh", "sessions"), "DSH 全部对话记录"),
            (os.path.join(env.home, ".dsh", "attachments"), "DSH 对话附件"),
            (os.path.join(env.home, ".dsh", "dsh-session-archive"), "DSH 会话归档"),
            (os.path.join(env.home, ".dsh", "skills"), "DSH 已安装技能"),
            (os.path.join(env.home, ".dsh", "dsh-runtimes"), "DSH 运行时依赖"),
            (os.path.join(env.home, ".dsh", "storages"), "DSH 本地存储与配置"),
            (os.path.join(env.home, ".dsh", "profiles", "desktop", "node_modules"), "DSH 插件依赖"),
            (os.path.join(env.home, ".dsh", "profiles", "desktop", ".plugin-manager"), "DSH 插件管理器状态"),
            (os.path.join(env.home, ".dsh", "profiles", "web"), "DSH Web 配置"),
            (os.path.join(env.home, ".dsh", "task-board"), "DSH 任务看板数据"),
            (os.path.join(env.home, ".dsh", "dsh-usage"), "DSH 用量记录"),
            (os.path.join(env.home, ".dsh", "llm-deepseek"), "DSH 模型配置"),
            (os.path.join(env.home, ".dsh", "openai-gateway"), "DSH 网关配置"),
            (os.path.join(env.home, ".dsh", "channel-pack"), "DSH 渠道配置"),
            (os.path.join(env.home, ".dsh", "our-free-model"), "DSH 模型扩展数据"),
            (os.path.join(env.home, ".dsh", "whale-audio"), "DSH 桌宠音频"),
            (os.path.join(env.home, ".dsh", "whale-bubble-imgs"), "DSH 桌宠图片"),
            (os.path.join(env.home, ".dsh", "whale-roles"), "DSH 桌宠角色"),
            (os.path.join(env.home, ".dsh-wallpaper-engine", "bin"), "DSH 壁纸引擎组件"),
            (os.path.join(env.home, ".dsh-wallpaper-engine", "fontsets"), "DSH 壁纸引擎字体"),
            (os.path.join(env.documents, "deepseek-harness"), "DSH 文档工作区（含项目交付物）"),
            (os.path.join(env.appdata, "@deepseek-ai", "dsh-desktop", "Local Storage"), "DSH 本地状态与登录信息"),
            (os.path.join(env.appdata, "@deepseek-ai", "dsh-desktop", "Session Storage"), "DSH 会话状态"),
            (os.path.join(env.appdata, "@deepseek-ai", "dsh-desktop", "Network"), "DSH 登录态与 Cookie"),
            (os.path.join(env.appdata, "@deepseek-ai", "dsh-desktop", "Partitions"), "DSH 平台分区登录状态"),
            # CC Switch 保护
            (os.path.join(env.home, ".cc-switch", "skills"), "CC Switch 技能库"),
            (os.path.join(env.home, ".cc-switch", "backups"), "CC Switch 配置备份"),
            # 本程序源码（但允许 _quarantine 内部独立管理）
        ]
        for d in active_dsh:
            self.protected_subtrees.append((d, "DeepSeek Harness 当前活跃安装目录"))

        # Codex MSIX 包内的登录状态和配置
        pkg = env.codex_main_package()
        if pkg:
            web_default = os.path.join(pkg, "LocalCache", "Roaming", "Codex", "web", "Codex", "Default")
            self.protected_subtrees.extend([
                (os.path.join(pkg, "LocalState"), "Codex 包运行状态"),
                (os.path.join(pkg, "RoamingState"), "Codex 包漫游状态"),
                (os.path.join(pkg, "Settings"), "Codex 包设置"),
                (os.path.join(pkg, "SystemAppData"), "Codex 系统应用数据"),
                (os.path.join(web_default, "Local Storage"), "ChatGPT / Codex 登录本地存储"),
                (os.path.join(web_default, "Session Storage"), "ChatGPT / Codex 会话状态"),
                (os.path.join(web_default, "Network"), "ChatGPT / Codex Cookie 与登录态"),
                (os.path.join(web_default, "IndexedDB"), "ChatGPT / Codex 网页数据库"),
            ])
        for p in env.codex_packages():
            if "primaryruntime" in os.path.basename(p).lower():
                self.protected_subtrees.append((p, "Codex 当前已安装运行时包"))

        # 绝对受保护的精确文件前缀（根目录下 sqlite/json/yaml 等）
        self.protected_exact_files: set[str] = set()
        self._init_protected_exact_files()

    def _init_protected_exact_files(self) -> None:
        ag_root = os.path.join(self.env.home, ".gemini", "antigravity")
        codex_root = os.path.join(self.env.home, ".codex")
        dsh_root = os.path.join(self.env.home, ".dsh")
        for parent in (ag_root, codex_root, dsh_root):
            if os.path.isdir(parent):
                try:
                    for name in os.listdir(parent):
                        # 只放行非常明确的崩溃/临时备份文件（..codex-global-state.json.bak.tmp-*）
                        low = name.lower()
                        if ".bak.tmp-" in low or low.endswith(".log"):
                            continue
                        full = os.path.join(parent, name)
                        if os.path.isfile(full):
                            self.protected_exact_files.add(norm_key(full))
                except OSError:
                    pass

    def _check_brain_protection(self, npath: str) -> tuple[bool, str]:
        brain_root = norm_path(os.path.join(self.env.home, ".gemini", "antigravity", "brain"))
        if not is_subpath(npath, brain_root):
            return False, ""
        rel = os.path.relpath(npath, brain_root)
        if rel == ".":
            return True, "Antigravity brain 对话产物根目录"
        parts = Path(rel).parts
        cid = parts[0]
        if cid.lower() == "tempmediastorage":
            return False, ""
        if len(parts) == 1:
            return True, f"会话目录 {cid[:8]}…（包含对话记录与交付文档，禁止整目录删除）"
        # 活跃会话硬保护
        if cid.lower() in self.active_conversation_ids:
            return True, f"当前活跃会话 {cid[:8]}…（正在运行，禁止清理）"
        sub = parts[1].lower()
        # 根目录下的交付物 / metadata / 用户上传文件绝对保护
        if len(parts) == 2 and sub not in ("scratch", "browser_sandbox", ".system_generated"):
            return True, "会话交付文件 / Artifact / 元数据（严格保护）"
        if sub == ".user_uploaded":
            return True, "用户上传文件（严格保护）"
        if sub == ".system_generated":
            if len(parts) == 2:
                return True, "会话系统目录（包含对话日志 transcript.jsonl）"
            if parts[2].lower() == "logs":
                # 严禁删除 logs 目录本身或任何 .jsonl / .json / .txt 对话记录文件
                if len(parts) == 3:
                    return True, "对话日志目录（含 transcript.jsonl，禁止整目录删除）"
                ext = Path(parts[-1]).suffix.lower()
                if ext in (".jsonl", ".json", ".txt", ".md"):
                    return True, "对话转录日志 / 文本记录（严格保护）"
            if parts[2].lower() in ("messages", "steps", "tasks"):
                return True, "会话内部消息与步骤记录（严格保护）"
        # scratch 里的最终交付文档提示（允许审查但默认保护根目录直接 .md；scratch 内放行供 🟡 人工审查）
        return False, ""

    def _check_codex_documents_protection(self, npath: str) -> tuple[bool, str]:
        doc_codex = norm_path(os.path.join(self.env.documents, "Codex"))
        if not is_subpath(npath, doc_codex):
            return False, ""
        rel = os.path.relpath(npath, doc_codex)
        if rel == ".":
            return True, "Documents\\Codex 根目录"
        parts = Path(rel).parts
        lower_parts = [x.lower() for x in parts]
        # 任何名为 outputs 的目录或其内部文件都是最终交付物！
        if "outputs" in lower_parts:
            return True, "Codex 最终交付目录 (outputs)（绝对保护）"
        # 如果某个目录不是空目录，禁止把日期目录或任务根目录整体当作可删除项
        if len(parts) in (1, 2) and os.path.isdir(long_path(npath)):
            try:
                if not _is_dir_effectively_empty(npath):
                    if len(parts) == 1:
                        return True, "非空日期目录（含任务或交付物，仅可展开查看子项）"
                    return True, "非空任务目录（请仅审查 work / tmp 子目录）"
            except OSError:
                return True, "无法读取目录状态，保守保护"
        return False, ""

    def is_protected(self, p: str | os.PathLike[str]) -> tuple[bool, str]:
        """检查某个路径是否命中红线保护锁。返回 (是否受保护, 原因)。"""
        npath = norm_path(p)
        nk = norm_key(npath)

        # 本工具自身的源代码与测试目录保护（排除 _quarantine 和 logs）
        if self.env.workspace_dir:
            ws = self.env.workspace_dir
            q_dir = os.path.join(ws, "_quarantine")
            if is_subpath(npath, ws) and not is_subpath(npath, q_dir):
                return True, "清理工具自身目录（防止误删程序）"

        if nk in self.never_delete_roots:
            return True, "系统 / 软件核心根目录（禁止删除）"

        if nk in self.protected_exact_files:
            return True, "核心数据库 / 配置 / 认证 / 状态文件（禁止删除）"

        # 精确文件名安全锁（防止删掉任意位置的 auth/credential/sqlite）
        fname = os.path.basename(npath).lower()
        if fname in ("auth.json", ".credentials.yaml", "conversation_summaries.db", "state_5.sqlite", "thread_history_1.sqlite"):
            return True, f"受保护关键文件：{os.path.basename(npath)}"

        for sub, reason in self.protected_subtrees:
            if is_subpath(npath, sub):
                return True, reason

        prot_b, reason_b = self._check_brain_protection(npath)
        if prot_b:
            return True, reason_b

        prot_c, reason_c = self._check_codex_documents_protection(npath)
        if prot_c:
            return True, reason_c

        return False, ""

    def has_protected_descendant(self, dir_path: str | os.PathLike[str], max_check: int = 8000) -> tuple[bool, str]:
        """删除目录前防御性复查：目录内部是否隐藏着受保护子项（如 outputs 或 .jsonl）。"""
        npath = norm_path(dir_path)
        if not os.path.isdir(long_path(npath)):
            return False, ""
        # 快速判断：是否在 protected_subtrees 的祖先路径上
        for sub, reason in self.protected_subtrees:
            if is_subpath(sub, npath):
                return True, f"内部包含受保护目录：{sub}（{reason}）"
        # 快速判断：brain 内部
        brain_root = norm_path(os.path.join(self.env.home, ".gemini", "antigravity", "brain"))
        if is_subpath(npath, brain_root):
            checked = 0
            for root, dirs, files in os.walk(long_path(npath), followlinks=False):
                for fn in files:
                    checked += 1
                    fp = os.path.join(root, fn)
                    prot, reason = self.is_protected(fp)
                    if prot:
                        return True, f"内部包含受保护文件：{fn}（{reason}）"
                    if checked >= max_check:
                        return False, ""
        # 快速判断：Documents/Codex 内部是否包含 outputs
        doc_codex = norm_path(os.path.join(self.env.documents, "Codex"))
        if is_subpath(npath, doc_codex):
            for root, dirs, files in os.walk(long_path(npath), followlinks=False):
                for dn in dirs:
                    if dn.lower() == "outputs":
                        return True, f"内部包含最终交付目录 outputs：{os.path.join(root, dn)}"
                if os.path.basename(root).lower() == "outputs":
                    return True, f"位于最终交付目录 outputs 内"
        return False, ""

    def classify_path_for_browser(self, p: str | os.PathLike[str]) -> tuple[str, str]:
        """为文件浏览器中的任意条目返回 (risk, reason)。"""
        npath = norm_path(p)
        prot, reason = self.is_protected(npath)
        if prot:
            return RISK_PROTECTED, reason

        low = npath.lower()
        name = os.path.basename(npath).lower()

        # 明显可重建缓存
        cache_dir_names = {
            "cache", "cache_data", "code cache", "gpucache", "grshadercache",
            "shadercache", "dawngraphitecache", "dawnwebgpucache", "gpupersistentcache",
            "no_vary_search",
        }
        parts_low = [x.lower() for x in Path(npath).parts]
        if any(c in parts_low for c in cache_dir_names):
            if "network" not in parts_low and "local storage" not in parts_low:
                return RISK_SAFE, "可自动重建的 Chromium / 应用缓存"

        if "updater" in low and (
            name in ("antigravity-updater", "@deepseek-aidsh-desktop-updater")
            or name.endswith(".exe")
            or name.endswith(".blockmap")
            or name == "pending"
        ):
            return RISK_SAFE, "更新器安装包缓存（软件已安装可清理）"

        if is_subpath(npath, self.env.temp) and (
            name.startswith("codex-")
            or name.startswith("openai-")
            or name.startswith("dsh-spill-")
            or name.startswith("dsh-")
            or (name.startswith("q") and name.endswith(".tmp"))
        ):
            return RISK_SAFE, "三款软件在系统临时目录 (%TEMP%) 遗留的临时项"

        if name == "browsermetrics-spare.pma":
            return RISK_SAFE, "Chromium 性能度量预分配临时文件"

        if "codex-windows-runtime-framework-" in low or "\\primary-download" in low:
            return RISK_SAFE, "Codex MSIX 运行时安装包下载缓存"

        if "\\.sandbox\\" in low and name.startswith("sandbox.") and name.endswith(".log"):
            return RISK_SAFE, "按日期生成的 Codex 沙盒日志"

        if ".bak.tmp-" in name:
            return RISK_SAFE, "写入中断留下的临时备份文件"

        if "deepseek harness.new-" in low:
            return RISK_REVIEW, "DeepSeek Harness 旧版本更新残留目录（请核对版本后确认）"

        if "\\brain\\" in low and ("\\scratch" in low or "\\browser_sandbox" in low):
            return RISK_REVIEW, "Antigravity 对话过程性文件 / 临时脚本 / 浏览器截图"

        if "\\documents\\codex\\" in low and ("\\work" in low or "\\tmp" in low):
            return RISK_REVIEW, "Codex 过程性工作目录（非 outputs，仍建议先核查内容）"

        if is_script_file(npath):
            return RISK_REVIEW, "脚本文件（默认不自动删除，请先预览确认）"

        if os.path.isdir(long_path(npath)):
            try:
                if _is_dir_effectively_empty(npath):
                    return RISK_SAFE, "空目录"
            except OSError:
                pass

        return RISK_REVIEW, "未明确白名单分类，按保守策略需人工审查"

    def validate_deletable(self, p: str | os.PathLike[str], allow_review: bool = True) -> tuple[bool, str]:
        """执行任何删除/移至回收站/隔离区之前的最终硬校验。"""
        npath = norm_path(p)
        lp = long_path(npath)

        if not os.path.exists(lp) and not os.path.islink(lp):
            return False, "路径不存在或已被清理"

        # 拒绝符号链接 / Junction，防止穿透误删
        if is_reparse_point(npath):
            return False, "检测到符号链接或 NTFS 联接点 (Reparse Point)，出于安全考虑拒绝操作"

        prot, reason = self.is_protected(npath)
        if prot:
            return False, f"【保护锁拦截】{reason}"

        if os.path.isdir(lp):
            has_prot, desc_reason = self.has_protected_descendant(npath)
            if has_prot:
                return False, f"【保护锁拦截】{desc_reason}"

        if not allow_review:
            risk, r_reason = self.classify_path_for_browser(npath)
            if risk != RISK_SAFE:
                return False, f"保守模式仅允许安全级项目：{r_reason}"

        return True, "OK"

    def is_safe_to_preview(self, p: str | os.PathLike[str]) -> tuple[bool, str]:
        npath = norm_path(p)
        lp = long_path(npath)
        if not os.path.isfile(lp):
            return False, "不是普通文件"
        if is_reparse_point(npath):
            return False, "符号链接文件不自动预览"
        if is_sensitive_file(npath):
            return False, "已拦截：受保护的敏感凭据 / 认证 / 密钥文件，不预览内容"
        if is_binary_no_preview(npath):
            return False, "二进制 / 数据库 / 媒体 / 压缩包文件，请用系统程序打开查看"
        return True, "OK"


def _is_dir_effectively_empty(npath: str) -> bool:
    """递归判断目录是否不包含任何文件（仅有空子目录也视为空）。"""
    lp = long_path(npath)
    for _, _, files in os.walk(lp, followlinks=False):
        if files:
            return False
    return True


def is_dir_empty(npath: str) -> bool:
    try:
        return _is_dir_effectively_empty(npath)
    except OSError:
        return False


def iter_safe_roots_summary(env: EnvironmentPaths) -> Iterable[str]:
    for lst in (env.codex_all_roots(), env.antigravity_all_roots(), env.dsh_all_roots()):
        for r in lst:
            yield r
