"""只读文件与目录浏览器、日期命名聚合视图（支持进度回调与面包屑）与安全预览。"""

from __future__ import annotations

import os
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any

from .jobs import ProgressReporter
from .metadata import MetadataStore
from .models import FileEntry, RISK_PROTECTED
from .safety import (
    EnvironmentPaths,
    SafetyPolicy,
    detect_app_from_path,
    is_date_named,
    is_dir_empty,
    is_hidden_entry,
    is_reparse_point,
    is_script_file,
    is_sensitive_file,
    long_path,
    norm_path,
)


def _fmt_ts(ts: float) -> str:
    if not ts or ts <= 0:
        return ""
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, ValueError):
        return ""


def _build_breadcrumbs(npath: str) -> list[dict[str, str]]:
    """构建 Windows 路径面包屑，便于目录浏览器一键跳回任意上级目录。"""
    p = Path(npath)
    crumbs: list[dict[str, str]] = []
    parts = p.parts
    if not parts:
        return crumbs
    acc = Path(parts[0])
    crumbs.append({"label": parts[0].rstrip("\\") or parts[0], "path": str(acc)})
    for part in parts[1:]:
        acc = acc / part
        crumbs.append({"label": part, "path": str(acc)})
    return crumbs


def _quick_dir_size(path: str, max_files: int = 12000) -> tuple[int, int, bool]:
    sz = 0
    fc = 0
    truncated = False
    lp = long_path(path)
    try:
        for root, dirs, files in os.walk(lp, followlinks=False):
            dirs[:] = [d for d in dirs if not is_reparse_point(os.path.join(root, d))]
            for fn in files:
                fp = os.path.join(root, fn)
                try:
                    sz += os.lstat(fp).st_size
                    fc += 1
                except OSError:
                    continue
                if fc >= max_files:
                    truncated = True
                    return sz, fc, truncated
    except OSError:
        pass
    return sz, fc, truncated


class FileExplorer:
    def __init__(self, env: EnvironmentPaths, policy: SafetyPolicy, meta: MetadataStore):
        self.env = env
        self.policy = policy
        self.meta = meta

    def list_dir(
        self,
        target_path: str,
        *,
        include_hidden: bool = True,
        compute_dir_sizes: bool = True,
        filter_mode: str = "all",
        search: str = "",
        max_entries: int = 400,
    ) -> dict[str, Any]:
        npath = norm_path(target_path)
        lp = long_path(npath)
        if not os.path.exists(lp):
            return {"error": f"目录不存在：{npath}", "path": npath, "breadcrumbs": [], "entries": []}
        if not os.path.isdir(lp):
            return {"error": f"不是目录：{npath}", "path": npath, "breadcrumbs": [], "entries": []}
        if is_reparse_point(npath):
            return {"error": "出于安全考虑，不展开符号链接或 NTFS 联接点", "path": npath, "breadcrumbs": [], "entries": []}

        parent = os.path.dirname(npath)
        if parent == npath:
            parent = ""

        q = search.strip().lower()
        entries: list[FileEntry] = []
        try:
            raw_names = os.listdir(lp)
        except OSError as e:
            return {"error": f"无法读取目录：{e}", "path": npath, "breadcrumbs": _build_breadcrumbs(npath), "entries": []}

        total_raw = len(raw_names)
        for name in sorted(raw_names, key=lambda s: s.lower()):
            full = os.path.join(npath, name)
            try:
                st = os.lstat(long_path(full))
            except OSError:
                continue
            reparse = is_reparse_point(full)
            hidden = is_hidden_entry(full)
            if not include_hidden and hidden:
                continue
            is_dir = os.path.isdir(long_path(full)) and not reparse
            date_named = is_date_named(name)
            script = (not is_dir) and is_script_file(full)
            sensitive = (not is_dir) and is_sensitive_file(full)
            empty = is_dir and is_dir_empty(full) if is_dir else False

            if filter_mode == "hidden" and not hidden:
                continue
            if filter_mode == "date" and not date_named:
                continue
            if filter_mode == "script" and not script:
                continue
            if filter_mode == "empty" and not empty:
                continue
            if q and q not in name.lower():
                continue

            tags: list[str] = []
            if is_dir:
                if compute_dir_sizes and total_raw <= 80 and not reparse:
                    d_sz, d_fc, trunc = _quick_dir_size(full, max_files=8000)
                    sz, fc = d_sz, d_fc
                    if trunc:
                        tags.append("体积估算")
                else:
                    sz, fc = None, None
            else:
                sz, fc = st.st_size, 1

            risk, risk_reason = self.policy.classify_path_for_browser(full)
            if hidden:
                tags.append("隐藏")
            if reparse:
                tags.append("联接点")
            if date_named:
                tags.append("日期命名")
            if script:
                tags.append("脚本")
            if sensitive:
                tags.append("敏感")
            if empty:
                tags.append("空目录")

            s_title = self.meta.lookup_session_title_for_path(full) if is_dir else ""
            entries.append(
                FileEntry(
                    name=name,
                    path=full,
                    is_dir=is_dir,
                    size_bytes=sz,
                    file_count=fc,
                    mtime=st.st_mtime,
                    mtime_str=_fmt_ts(st.st_mtime),
                    is_hidden=hidden,
                    is_reparse=reparse,
                    is_date_named=date_named,
                    is_script=script,
                    is_empty=empty,
                    is_sensitive=sensitive,
                    risk=risk,
                    risk_reason=risk_reason,
                    app=detect_app_from_path(full, self.env),
                    ext="" if is_dir else Path(name).suffix.lower(),
                    session_title=s_title,
                    tags=tags,
                )
            )
            if len(entries) >= max_entries:
                break

        entries.sort(key=lambda e: (0 if e.is_dir else 1, -(e.size_bytes or 0), e.name.lower()))
        self_risk, self_reason = self.policy.classify_path_for_browser(npath)
        return {
            "path": npath,
            "parent": parent,
            "breadcrumbs": _build_breadcrumbs(npath),
            "app": detect_app_from_path(npath, self.env),
            "risk": self_risk,
            "risk_reason": self_reason,
            "total_children": total_raw,
            "returned": len(entries),
            "truncated": len(entries) >= max_entries,
            "entries": [e.to_dict() for e in entries],
        }

    def scan_date_named_items(
        self,
        max_per_root: int = 200,
        reporter: ProgressReporter | None = None,
    ) -> dict[str, Any]:
        scan_roots = [
            (os.path.join(self.env.documents, "Codex"), "codex", 3),
            (os.path.join(self.env.home, ".codex", ".sandbox"), "codex", 2),
            (os.path.join(self.env.home, ".codex", "sessions"), "codex", 4),
            (os.path.join(self.env.home, ".codex", "archived_sessions"), "codex", 2),
            (os.path.join(self.env.home, ".codex", "visualizations"), "codex", 4),
            (os.path.join(self.env.home, ".gemini", "antigravity"), "antigravity", 3),
            (os.path.join(self.env.home, ".dsh"), "dsh", 3),
            (os.path.join(self.env.documents, "deepseek-harness"), "dsh", 3),
            (os.path.join(self.env.home, ".cc-switch", "skill-backups"), "related", 2),
        ]
        pkg = self.env.codex_main_package()
        if pkg:
            scan_roots.append((os.path.join(pkg, "LocalCache", "Local", "Codex", "Logs"), "codex", 4))
        if self.env.d_drive and os.path.isdir(self.env.d_drive):
            scan_roots.append((self.env.d_drive, "related", 1))

        results: list[dict[str, Any]] = []
        seen: set[str] = set()
        total_roots = len(scan_roots)

        for idx, (root_dir, app_tag, max_depth) in enumerate(scan_roots, start=1):
            if reporter is not None:
                reporter.check_cancelled()
                reporter.update(
                    percent=((idx - 1) / total_roots) * 95.0 + 2.0,
                    phase=f"正在索引日期命名项 ({idx}/{total_roots})",
                    current_item=root_dir,
                    done=idx - 1,
                    total=total_roots,
                    counters={"found_dates": len(results)},
                )
            if not os.path.isdir(root_dir):
                continue
            count_here = 0
            root_parts = len(Path(root_dir).parts)
            try:
                for cur, dirs, files in os.walk(long_path(root_dir), followlinks=False):
                    if reporter is not None and reporter.cancelled:
                        reporter.check_cancelled()
                    cur_clean = norm_path(cur)
                    depth = len(Path(cur_clean).parts) - root_parts
                    if depth >= max_depth:
                        dirs[:] = []
                    else:
                        dirs[:] = [
                            d for d in sorted(dirs)
                            if not is_reparse_point(os.path.join(cur_clean, d))
                            and d.lower() not in ("node_modules", ".venv", ".git", "$recycle.bin", "system volume information")
                        ]

                    for name in sorted(dirs) + sorted(files):
                        if not is_date_named(name):
                            continue
                        full = norm_path(os.path.join(cur_clean, name))
                        fk = full.lower()
                        if fk in seen:
                            continue
                        if root_dir == self.env.d_drive:
                            low_n = name.lower()
                            if not any(k in low_n for k in ("deepseek", "codex", "antigravity", "dsh", "backup", "cache", "tmp", "temp")):
                                continue
                        seen.add(fk)
                        is_dir = os.path.isdir(long_path(full))
                        try:
                            st = os.lstat(long_path(full))
                            mtime = st.st_mtime
                            fsize = st.st_size
                        except OSError:
                            continue
                        if is_dir:
                            sz, fc, _ = _quick_dir_size(full, max_files=5000)
                            empty = fc == 0
                        else:
                            sz, fc, empty = fsize, 1, False
                        risk, reason = self.policy.classify_path_for_browser(full)
                        results.append(
                            FileEntry(
                                name=name,
                                path=full,
                                is_dir=is_dir,
                                size_bytes=sz,
                                file_count=fc,
                                mtime=mtime,
                                mtime_str=_fmt_ts(mtime),
                                is_hidden=is_hidden_entry(full),
                                is_reparse=is_reparse_point(full),
                                is_date_named=True,
                                is_script=(not is_dir) and is_script_file(full),
                                is_empty=empty,
                                is_sensitive=(not is_dir) and is_sensitive_file(full),
                                risk=risk,
                                risk_reason=reason,
                                app=app_tag if app_tag != "related" else detect_app_from_path(full, self.env),
                                ext="" if is_dir else Path(name).suffix.lower(),
                                session_title=self.meta.lookup_session_title_for_path(full),
                                tags=(["空目录"] if empty else []) + (["隐藏"] if is_hidden_entry(full) else []) + (["脚本"] if (not is_dir and is_script_file(full)) else []),
                            ).to_dict()
                        )
                        count_here += 1
                        if count_here >= max_per_root:
                            break
                    if count_here >= max_per_root:
                        break
            except OSError:
                continue

        results.sort(key=lambda d: (0 if d["risk"] != RISK_PROTECTED else 1, -d["mtime"], d["path"].lower()))
        if reporter is not None:
            reporter.update(
                percent=100,
                phase="日期命名索引完成",
                current_item=f"共发现 {len(results)} 项",
                done=total_roots,
                total=total_roots,
                counters={"found_dates": len(results)},
            )
        return {
            "count": len(results),
            "empty_count": sum(1 for r in results if r["is_empty"]),
            "safe_count": sum(1 for r in results if r["risk"] == "safe"),
            "review_count": sum(1 for r in results if r["risk"] == "review"),
            "protected_count": sum(1 for r in results if r["risk"] == RISK_PROTECTED),
            "entries": results,
        }

    def preview_file(self, target_path: str, max_lines: int = 200, max_bytes: int = 64 * 1024) -> dict[str, Any]:
        npath = norm_path(target_path)
        ok, msg = self.policy.is_safe_to_preview(npath)
        if not ok:
            return {"allowed": False, "path": npath, "reason": msg, "content": ""}
        try:
            st = os.lstat(long_path(npath))
            with open(long_path(npath), "rb") as f:
                raw = f.read(max_bytes)
            if b"\x00" in raw[:2048]:
                return {
                    "allowed": False,
                    "path": npath,
                    "reason": "检测到二进制内容，已跳过预览",
                    "content": "",
                }
            text = raw.decode("utf-8", errors="replace")
            lines = text.splitlines()
            truncated = len(lines) > max_lines or st.st_size > max_bytes
            return {
                "allowed": True,
                "path": npath,
                "size_bytes": st.st_size,
                "truncated": truncated,
                "line_count": min(len(lines), max_lines),
                "content": "\n".join(lines[:max_lines]),
            }
        except OSError as e:
            return {"allowed": False, "path": npath, "reason": f"读取失败：{e}", "content": ""}

    def reveal_in_explorer(self, target_path: str) -> tuple[bool, str]:
        npath = norm_path(target_path)
        if not os.path.exists(long_path(npath)):
            return False, "路径不存在"
        try:
            if os.name == "nt":
                if os.path.isdir(long_path(npath)):
                    subprocess.Popen(["explorer.exe", npath])
                else:
                    subprocess.Popen(["explorer.exe", f"/select,{npath}"])
                return True, "已在资源管理器中打开"
            return False, "当前系统不支持资源管理器定位"
        except OSError as e:
            return False, f"打开失败：{e}"
