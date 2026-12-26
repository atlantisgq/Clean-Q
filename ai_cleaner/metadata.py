"""只读会话元数据解析器。

用于给 UUID 文件夹（Antigravity brain、Codex sessions/日期、DSH sessions）
附上真实会话标题、最后修改时间与是否处于活跃状态，方便用户核查。

安全保证：
- 绝不向任何源数据库写入；
- 若数据库正被占用或存在 WAL，先尝试 read-only URI，失败则复制主库与 WAL/SHM 到临时目录只读打开后立即删除副本。
"""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
import tempfile
from datetime import datetime
from pathlib import Path

from .models import APP_ANTIGRAVITY, APP_CODEX, APP_DSH, SessionMeta
from .safety import EnvironmentPaths, long_path


def _fmt_ts(ts: float) -> str:
    if not ts or ts <= 0:
        return ""
    try:
        # 毫秒时间戳兼容
        if ts > 1e12:
            ts = ts / 1000.0
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, ValueError):
        return ""


def _parse_any_time(val: object) -> float:
    if val is None:
        return 0.0
    if isinstance(val, (int, float)):
        v = float(val)
        return v / 1000.0 if v > 1e12 else v
    s = str(val).strip()
    if not s:
        return 0.0
    if s.isdigit():
        v = float(s)
        return v / 1000.0 if v > 1e12 else v
    try:
        s2 = s.replace("Z", "+00:00")
        dt = datetime.fromisoformat(s2)
        return dt.timestamp()
    except ValueError:
        return 0.0


def _open_sqlite_readonly(db_path: str):
    """返回 (connection, temp_dir_to_cleanup | None)。"""
    p = Path(db_path)
    if not p.is_file():
        return None, None
    # 首选：复制到临时目录（带 WAL/SHM）以保证 0 锁冲突且可读到最新未 checkpoint 行
    tmpdir = None
    try:
        # 若数据库过大（>120MB）避免复制，直接只读打开
        if p.stat().st_size <= 120 * 1024 * 1024:
            tmpdir = tempfile.mkdtemp(prefix="aicleaner_meta_")
            dst = Path(tmpdir) / p.name
            shutil.copy2(long_path(p), dst)
            for suffix in ("-wal", "-shm"):
                side = Path(str(p) + suffix)
                if side.is_file():
                    try:
                        shutil.copy2(long_path(side), Path(tmpdir) / (p.name + suffix))
                    except OSError:
                        pass
            con = sqlite3.connect(f"file:{dst.as_posix()}?mode=ro", uri=True, timeout=2.0)
            return con, tmpdir
    except Exception:
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)
            tmpdir = None

    # 回退：直接只读 immutable 打开
    try:
        con = sqlite3.connect(f"file:{p.as_posix()}?mode=ro&immutable=1", uri=True, timeout=2.0)
        return con, None
    except Exception:
        return None, None


def _close_sqlite(con, tmpdir: str | None) -> None:
    try:
        if con is not None:
            con.close()
    except Exception:
        pass
    if tmpdir:
        shutil.rmtree(tmpdir, ignore_errors=True)


def load_antigravity_sessions(env: EnvironmentPaths) -> dict[str, SessionMeta]:
    """读取 ~/.gemini/antigravity/conversation_summaries.db。"""
    db = os.path.join(env.home, ".gemini", "antigravity", "conversation_summaries.db")
    result: dict[str, SessionMeta] = {}
    con, tmpdir = _open_sqlite_readonly(db)
    if con is None:
        return result
    try:
        cur = con.cursor()
        rows = cur.execute(
            """
            SELECT conversation_id, title, preview, last_modified_time,
                   workspace_uris, status, not_fully_idle, killed
            FROM conversation_summaries
            """
        ).fetchall()
        cur_env_cid = os.environ.get("ANTIGRAVITY_CONVERSATION_ID", "").strip().lower()
        for r in rows:
            cid = str(r[0] or "").strip()
            if not cid:
                continue
            title = str(r[1] or "").strip() or str(r[2] or "").strip()[:60] or cid[:8]
            preview = str(r[2] or "").strip()[:140]
            ts = _parse_any_time(r[3])
            ws = str(r[4] or "").strip()
            status = str(r[5] or "").strip().lower()
            not_idle = bool(r[6])
            killed = bool(r[7])
            is_active = (
                cid.lower() == cur_env_cid
                or (not_idle and not killed)
                or status in ("running", "active", "in_progress")
            )
            result[cid.lower()] = SessionMeta(
                app=APP_ANTIGRAVITY,
                session_id=cid,
                title=title,
                preview=preview,
                updated_at=ts,
                updated_str=_fmt_ts(ts),
                cwd=ws,
                is_active=is_active,
            )
    except Exception:
        pass
    finally:
        _close_sqlite(con, tmpdir)
    return result


def load_codex_sessions(env: EnvironmentPaths) -> dict[str, SessionMeta]:
    """读取 ~/.codex/state_5.sqlite。"""
    db = os.path.join(env.home, ".codex", "state_5.sqlite")
    result: dict[str, SessionMeta] = {}
    con, tmpdir = _open_sqlite_readonly(db)
    if con is None:
        return result
    try:
        cur = con.cursor()
        rows = cur.execute(
            """
            SELECT id, title, preview, cwd, updated_at, archived
            FROM threads
            """
        ).fetchall()
        for r in rows:
            tid = str(r[0] or "").strip()
            if not tid:
                continue
            title = str(r[1] or "").strip() or str(r[2] or "").strip()[:60] or tid[:8]
            preview = str(r[2] or "").strip()[:140]
            cwd = str(r[3] or "").strip()
            ts = _parse_any_time(r[4])
            archived = bool(r[5])
            result[tid.lower()] = SessionMeta(
                app=APP_CODEX,
                session_id=tid,
                title=title,
                preview=preview,
                updated_at=ts,
                updated_str=_fmt_ts(ts),
                cwd=cwd,
                archived=archived,
            )
    except Exception:
        pass
    finally:
        _close_sqlite(con, tmpdir)
    return result


def decode_dsh_workspace_dirname(name: str) -> str:
    """解码 DSH 会话目录名，如 --C-Users-demo-Desktop-~7B80~5386-- -> C:\\Users\\demo\\Desktop\\简历。"""
    raw = name.strip("-")
    if not raw:
        return name
    # ~XXXX -> Unicode char
    def _repl(m: re.Match[str]) -> str:
        try:
            return chr(int(m.group(1), 16))
        except ValueError:
            return m.group(0)

    decoded = re.sub(r"~([0-9a-fA-F]{4})", _repl, raw)
    # 还原盘符格式
    decoded = re.sub(r"^([A-Za-z])-", r"\1:\\", decoded)
    return decoded


def load_dsh_sessions(env: EnvironmentPaths) -> dict[str, SessionMeta]:
    """只读列出 ~/.dsh/sessions/ 中的工作区与会话元数据。"""
    sessions_root = os.path.join(env.home, ".dsh", "sessions")
    result: dict[str, SessionMeta] = {}
    if not os.path.isdir(sessions_root):
        return result
    try:
        for ws_dir in os.listdir(sessions_root):
            ws_full = os.path.join(sessions_root, ws_dir)
            if not os.path.isdir(ws_full):
                continue
            cwd = decode_dsh_workspace_dirname(ws_dir)
            for sdir in os.listdir(ws_full):
                sfull = os.path.join(ws_full, sdir)
                if not os.path.isdir(sfull):
                    continue
                try:
                    mtime = os.path.getmtime(long_path(sfull))
                except OSError:
                    mtime = 0.0
                result[sdir.lower()] = SessionMeta(
                    app=APP_DSH,
                    session_id=sdir,
                    title=f"{os.path.basename(cwd) or cwd} ({sdir[:16]})",
                    preview=cwd,
                    updated_at=mtime,
                    updated_str=_fmt_ts(mtime),
                    cwd=cwd,
                )
    except OSError:
        pass
    return result


class MetadataStore:
    def __init__(self, env: EnvironmentPaths):
        self.env = env
        self.antigravity: dict[str, SessionMeta] = {}
        self.codex: dict[str, SessionMeta] = {}
        self.dsh: dict[str, SessionMeta] = {}
        self.refresh()

    def refresh(self) -> None:
        self.antigravity = load_antigravity_sessions(self.env)
        self.codex = load_codex_sessions(self.env)
        self.dsh = load_dsh_sessions(self.env)

    def active_antigravity_ids(self) -> set[str]:
        return {k for k, v in self.antigravity.items() if v.is_active}

    def get_antigravity_title(self, cid: str) -> str:
        meta = self.antigravity.get(cid.lower())
        return meta.title if meta else ""

    def lookup_session_title_for_path(self, p: str) -> str:
        low = p.lower()
        # Antigravity brain/<uuid>
        m = re.search(r"\\brain\\([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", low)
        if m:
            meta = self.antigravity.get(m.group(1))
            if meta:
                return meta.title
        # DSH sessions/<encoded-cwd>/<session-id>
        m2 = re.search(r"\\\.dsh\\sessions\\([^\\]+)", low)
        if m2:
            # 用原路径大小写解码
            parts = Path(p).parts
            for i, part in enumerate(parts):
                if part.lower() == "sessions" and i + 1 < len(parts):
                    return decode_dsh_workspace_dirname(parts[i + 1])
        return ""

    def summary(self) -> dict[str, int]:
        return {
            "antigravity_sessions": len(self.antigravity),
            "antigravity_active": len(self.active_antigravity_ids()),
            "codex_sessions": len(self.codex),
            "dsh_sessions": len(self.dsh),
        }
