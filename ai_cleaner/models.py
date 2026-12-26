"""数据结构定义。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


RISK_SAFE = "safe"           # 🟢 安全可清（仍需用户确认）
RISK_REVIEW = "review"       # 🟡 谨慎审查（默认绝不勾选）
RISK_PROTECTED = "protected" # 🔴 严格保护（只读浏览，引擎层禁止删除）

APP_CODEX = "codex"
APP_ANTIGRAVITY = "antigravity"
APP_DSH = "dsh"
APP_SYSTEM = "related"

APP_LABELS = {
    APP_CODEX: "ChatGPT 桌面端 (Codex)",
    APP_ANTIGRAVITY: "反重力桌面端 (Antigravity)",
    APP_DSH: "DeepSeek Harness (DSH)",
    APP_SYSTEM: "关联 / C·D 盘",
}

RISK_LABELS = {
    RISK_SAFE: "安全清理",
    RISK_REVIEW: "谨慎审查",
    RISK_PROTECTED: "受保护",
}


@dataclass
class CleanupItem:
    id: str
    app: str
    category: str
    title: str
    path: str
    risk: str
    reason: str
    size_bytes: int = 0
    file_count: int = 0
    is_dir: bool = False
    is_hidden: bool = False
    is_date_named: bool = False
    is_script: bool = False
    is_empty: bool = False
    mtime: float = 0.0
    mtime_str: str = ""
    session_id: str = ""
    session_title: str = ""
    recommended: bool = False
    app_running: bool = False
    warnings: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    drive: str = ""
    source_rule: str = ""
    is_reparse: bool = False

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["app_label"] = APP_LABELS.get(self.app, self.app)
        d["risk_label"] = RISK_LABELS.get(self.risk, self.risk)
        return d


@dataclass
class AppRoot:
    id: str
    app: str
    label: str
    path: str
    drive: str
    role: str           # cache | data | workspace | updater | install | leftover | temp | related
    risk: str
    exists: bool = True
    is_hidden: bool = False
    note: str = ""
    size_bytes: int | None = None
    file_count: int | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["app_label"] = APP_LABELS.get(self.app, self.app)
        d["risk_label"] = RISK_LABELS.get(self.risk, self.risk)
        return d


@dataclass
class FileEntry:
    name: str
    path: str
    is_dir: bool
    size_bytes: int | None
    file_count: int | None
    mtime: float
    mtime_str: str
    is_hidden: bool
    is_reparse: bool
    is_date_named: bool
    is_script: bool
    is_empty: bool
    is_sensitive: bool
    risk: str
    risk_reason: str
    app: str
    ext: str = ""
    session_title: str = ""
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["app_label"] = APP_LABELS.get(self.app, self.app)
        d["risk_label"] = RISK_LABELS.get(self.risk, self.risk)
        return d


@dataclass
class SessionMeta:
    app: str
    session_id: str
    title: str
    preview: str = ""
    updated_at: float = 0.0
    updated_str: str = ""
    cwd: str = ""
    is_active: bool = False
    archived: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CleanerConfig:
    retention_days: int = 7              # 保守默认：7 天内修改的过程文件/日志不建议清理
    include_optional_related: bool = True # 是否扫描关联工具（如 .dsh-wallpaper-engine/cache, .cc-switch/skill-backups）
    delete_mode: str = "recycle"         # "recycle" | "quarantine"
    quarantine_fallback: bool = True     # 回收站失败/超限则自动转为同盘安全隔离区
    extra_roots: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
