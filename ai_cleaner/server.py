"""本地安全 Web UI 服务端（Clean-Q，支持异步进度任务 API 与全面安全加固）。"""

from __future__ import annotations

import json
import mimetypes
import os
import secrets
import shutil
import subprocess
import threading
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import __app_name__, __version__
from .cleaner import CleanEngine
from .explorer import FileExplorer
from .exporter import export_csv, export_json, export_markdown
from .jobs import JobManager, ProgressReporter
from .models import CleanerConfig
from .scanner import SCAN_STEPS, Scanner
from .safety import EnvironmentPaths, detect_running_apps, norm_path


WEB_DIR = Path(__file__).resolve().parent / "web"


def _find_app_browser() -> str | None:
    if os.name != "nt":
        return None
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    for name in ("msedge.exe", "chrome.exe"):
        found = shutil.which(name)
        if found:
            return found
    return None


def _get_disk_info() -> list[dict[str, Any]]:
    drives: list[dict[str, Any]] = []
    for letter in ("C", "D", "E", "F"):
        root = f"{letter}:\\"
        if not os.path.exists(root):
            continue
        try:
            usage = shutil.disk_usage(root)
            drives.append({
                "drive": f"{letter}:",
                "root": root,
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
            })
        except OSError:
            continue
    return drives


class CleanerAppState:
    def __init__(self, workspace_dir: str):
        self.workspace_dir = norm_path(workspace_dir)
        self.config_path = os.path.join(self.workspace_dir, "config.json")
        self.env = EnvironmentPaths.from_system(workspace_dir=self.workspace_dir)
        self.config = self._load_config()
        self.scanner = Scanner(self.env, self.config)
        self.explorer = FileExplorer(self.env, self.scanner.policy, self.scanner.meta)
        self.cleaner = CleanEngine(self.env, self.scanner.policy, base_data_dir=self.workspace_dir)
        self.jobs = JobManager()
        self.last_scan: dict[str, Any] | None = None
        self.last_scan_item_meta: dict[str, dict[str, Any]] = {}
        self.lock = threading.RLock()
        self.token = secrets.token_urlsafe(32)
        self.port = 0
        self.server: ThreadingHTTPServer | None = None

    def _load_config(self) -> CleanerConfig:
        if os.path.isfile(self.config_path):
            try:
                raw = json.loads(Path(self.config_path).read_text(encoding="utf-8"))
                return CleanerConfig(
                    retention_days=max(0, min(365, int(raw.get("retention_days", 7)))),
                    include_optional_related=bool(raw.get("include_optional_related", True)),
                    delete_mode=raw.get("delete_mode") if raw.get("delete_mode") in ("recycle", "quarantine", "permanent") else "recycle",
                    quarantine_fallback=bool(raw.get("quarantine_fallback", True)),
                    extra_roots=[str(x) for x in raw.get("extra_roots", []) if isinstance(x, str)],
                )
            except Exception:
                pass
        return CleanerConfig()

    def save_config(self, updates: dict[str, Any]) -> CleanerConfig:
        with self.lock:
            if "retention_days" in updates:
                self.config.retention_days = max(0, min(365, int(updates["retention_days"])))
            if "include_optional_related" in updates:
                self.config.include_optional_related = bool(updates["include_optional_related"])
            if "delete_mode" in updates and updates["delete_mode"] in ("recycle", "quarantine", "permanent"):
                self.config.delete_mode = updates["delete_mode"]
            if "quarantine_fallback" in updates:
                self.config.quarantine_fallback = bool(updates["quarantine_fallback"])
            if "extra_roots" in updates and isinstance(updates["extra_roots"], list):
                cleaned = []
                for x in updates["extra_roots"]:
                    if isinstance(x, str) and x.strip():
                        nx = norm_path(x.strip())
                        if os.path.isdir(nx) and nx not in cleaned:
                            cleaned.append(nx)
                self.config.extra_roots = cleaned
            self.scanner.config = self.config
            try:
                Path(self.config_path).write_text(
                    json.dumps(self.config.to_dict(), ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
            except OSError:
                pass
            return self.config

    def run_scan(self, reporter: ProgressReporter | None = None) -> dict[str, Any]:
        # 不在整个扫描期间持有锁，以便前端同时轮询 /api/jobs/<id> 与浏览已加载信息
        local_scanner = Scanner(self.env, self.config)
        res = local_scanner.scan(reporter=reporter)
        with self.lock:
            self.scanner = local_scanner
            self.explorer = FileExplorer(self.env, local_scanner.policy, local_scanner.meta)
            self.cleaner = CleanEngine(self.env, local_scanner.policy, base_data_dir=self.workspace_dir)
            self.last_scan = res
            self.last_scan_item_meta = {
                it["path"].lower(): {
                    "app": it.get("app", ""),
                    "title": it.get("title", ""),
                    "risk": it.get("risk", ""),
                }
                for it in res.get("items", [])
            }
        return res


def _make_handler(state: CleanerAppState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _valid_host_and_origin(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            allowed_hosts = {f"127.0.0.1:{state.port}", f"localhost:{state.port}"}
            if host not in allowed_hosts:
                return False
            origin = (self.headers.get("Origin") or "").strip().lower()
            if origin and origin not in {f"http://127.0.0.1:{state.port}", f"http://localhost:{state.port}"}:
                return False
            return True

        def _require_csrf(self) -> bool:
            tok = self.headers.get("X-Cleaner-Token") or ""
            return secrets.compare_digest(tok, state.token)

        def _send_json(self, payload: Any, status: int = 200) -> None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)

        def _send_text(self, text: str, content_type: str, filename: str = "") -> None:
            data = text.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            if filename:
                encoded_fn = urllib.parse.quote(filename)
                self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{encoded_fn}")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0 or length > 4 * 1024 * 1024:
                return {}
            raw = self.rfile.read(length)
            try:
                val = json.loads(raw.decode("utf-8"))
                return val if isinstance(val, dict) else {}
            except Exception:
                return {}

        def _serve_static(self, rel_path: str) -> None:
            if rel_path in ("", "/"):
                html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
                html = html.replace("__CLEANER_CSRF_TOKEN__", state.token)
                data = html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'")
                self.send_header("X-Frame-Options", "DENY")
                self.end_headers()
                self.wfile.write(data)
                return

            clean_rel = rel_path.lstrip("/").replace("\\", "/")
            if ".." in clean_rel.split("/"):
                self._send_json({"error": "Forbidden"}, 403)
                return
            fpath = (WEB_DIR / clean_rel).resolve()
            if not str(fpath).startswith(str(WEB_DIR.resolve())) or not fpath.is_file():
                self._send_json({"error": "Not found"}, 404)
                return
            ctype, _ = mimetypes.guess_type(str(fpath))
            if str(fpath).endswith(".js"):
                ctype = "application/javascript; charset=utf-8"
            elif str(fpath).endswith(".css"):
                ctype = "text/css; charset=utf-8"
            data = fpath.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", ctype or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            if not self._valid_host_and_origin():
                self._send_json({"error": "Invalid Host/Origin"}, 403)
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if not path.startswith("/api/"):
                self._serve_static(path)
                return

            if not self._require_csrf():
                self._send_json({"error": "Unauthorized token"}, 403)
                return

            try:
                if path == "/api/info":
                    self._send_json({
                        "app_name": __app_name__,
                        "version": __version__,
                        "workspace_dir": state.workspace_dir,
                        "config": state.config.to_dict(),
                        "disks": _get_disk_info(),
                        "running_apps": detect_running_apps(),
                        "has_scan": state.last_scan is not None,
                    })
                elif path == "/api/last-scan":
                    if state.last_scan is None:
                        self._send_json({"scanned": False})
                    else:
                        self._send_json({"scanned": True, "data": state.last_scan})
                elif path == "/api/jobs":
                    self._send_json({"jobs": state.jobs.list_recent()})
                elif path.startswith("/api/jobs/"):
                    jid = path[len("/api/jobs/"):].strip("/")
                    info = state.jobs.get(jid)
                    if info is None:
                        self._send_json({"error": "任务不存在"}, 404)
                    else:
                        self._send_json(info)
                elif path == "/api/date-files":
                    with state.lock:
                        exp = state.explorer
                    self._send_json(exp.scan_date_named_items())
                elif path == "/api/explore":
                    target = (qs.get("path") or [state.env.home])[0]
                    include_hidden = (qs.get("hidden") or ["1"])[0] == "1"
                    compute_sizes = (qs.get("sizes") or ["1"])[0] == "1"
                    filter_mode = (qs.get("filter") or ["all"])[0]
                    search = (qs.get("q") or [""])[0]
                    with state.lock:
                        exp = state.explorer
                    self._send_json(exp.list_dir(
                        target,
                        include_hidden=include_hidden,
                        compute_dir_sizes=compute_sizes,
                        filter_mode=filter_mode,
                        search=search,
                    ))
                elif path == "/api/preview":
                    target = (qs.get("path") or [""])[0]
                    if not target:
                        self._send_json({"allowed": False, "reason": "缺少路径", "content": ""}, 400)
                        return
                    with state.lock:
                        exp = state.explorer
                    self._send_json(exp.preview_file(target))
                elif path == "/api/quarantine":
                    with state.lock:
                        batches = state.cleaner.list_quarantine_batches()
                        roots = state.cleaner.get_quarantine_roots_info()
                    self._send_json({"batches": batches, "roots": roots})
                elif path == "/api/logs":
                    with state.lock:
                        logs = state.cleaner.list_audit_logs()
                    self._send_json({"logs": logs})
                elif path == "/api/export":
                    fmt = (qs.get("format") or ["md"])[0].lower()
                    scan_data = state.last_scan or state.run_scan()
                    if fmt == "json":
                        self._send_text(export_json(scan_data), "application/json; charset=utf-8", "Clean-Q_report.json")
                    elif fmt == "csv":
                        self._send_text(export_csv(scan_data), "text/csv; charset=utf-8", "Clean-Q_report.csv")
                    else:
                        self._send_text(export_markdown(scan_data), "text/markdown; charset=utf-8", "Clean-Q_report.md")
                else:
                    self._send_json({"error": "Unknown API"}, 404)
            except Exception as e:
                self._send_json({"error": str(e)}, 500)

        def do_POST(self) -> None:
            if not self._valid_host_and_origin() or not self._require_csrf():
                self._send_json({"error": "Forbidden"}, 403)
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            body = self._read_json_body()

            try:
                # 异步任务启动接口（返回 job_id，前端轮询真实进度）
                if path == "/api/jobs/scan":
                    job = state.jobs.start(
                        kind="scan",
                        title="全盘只读扫描",
                        steps=SCAN_STEPS,
                        worker=lambda rep: state.run_scan(reporter=rep),
                    )
                    self._send_json({"job_id": job.job_id, "job": job.to_dict(include_result=False)})
                elif path == "/api/jobs/dates":
                    with state.lock:
                        exp = state.explorer
                    job = state.jobs.start(
                        kind="dates",
                        title="日期命名文件聚合索引",
                        steps=["遍历目录树", "识别日期与属性", "风险分级汇总"],
                        worker=lambda rep: exp.scan_date_named_items(reporter=rep),
                    )
                    self._send_json({"job_id": job.job_id, "job": job.to_dict(include_result=False)})
                elif path == "/api/jobs/preview-clean":
                    paths = [str(p) for p in body.get("paths", []) if isinstance(p, str)]
                    mode = str(body.get("mode") or state.config.delete_mode)
                    with state.lock:
                        cleaner = CleanEngine(state.env, state.scanner.policy, base_data_dir=state.workspace_dir)
                        meta_map = dict(state.last_scan_item_meta)
                        fallback = state.config.quarantine_fallback
                    job = state.jobs.start(
                        kind="preview_clean",
                        title="清理前安全校验预览",
                        steps=["硬保护锁校验", "体积统计", "生成确认清单"],
                        worker=lambda rep: cleaner.execute(
                            paths, mode=mode, dry_run=True, allow_review=True,
                            fallback_to_quarantine=fallback, item_meta_map=meta_map, reporter=rep,
                        ),
                    )
                    self._send_json({"job_id": job.job_id, "job": job.to_dict(include_result=False)})
                elif path == "/api/jobs/clean":
                    if body.get("confirmed") is not True:
                        self._send_json({"error": "必须先经过用户二次确认"}, 400)
                        return
                    paths = [str(p) for p in body.get("paths", []) if isinstance(p, str)]
                    mode = str(body.get("mode") or state.config.delete_mode)
                    if mode == "permanent" and body.get("permanent_confirmed") is not True:
                        self._send_json({"error": "直接永久删除不可恢复，必须显式二次确认 (permanent_confirmed=true)"}, 400)
                        return
                    with state.lock:
                        cleaner = CleanEngine(state.env, state.scanner.policy, base_data_dir=state.workspace_dir)
                        meta_map = dict(state.last_scan_item_meta)
                        fallback = state.config.quarantine_fallback
                    job = state.jobs.start(
                        kind="clean",
                        title="执行直接永久删除（不可恢复）" if mode == "permanent" else "执行可恢复安全清理",
                        steps=["逐项保护校验", "直接永久删除" if mode == "permanent" else "移入回收站 / 隔离区", "清理后复查与日志"],
                        worker=lambda rep: cleaner.execute(
                            paths, mode=mode, dry_run=False, allow_review=True,
                            fallback_to_quarantine=fallback, item_meta_map=meta_map, reporter=rep,
                        ),
                    )
                    self._send_json({"job_id": job.job_id, "job": job.to_dict(include_result=False)})
                elif path == "/api/jobs/restore":
                    batch_id = str(body.get("batch_id") or "")
                    idx = body.get("index")
                    idx_int = int(idx) if idx is not None else None
                    with state.lock:
                        cleaner = state.cleaner
                    job = state.jobs.start(
                        kind="restore",
                        title="还原隔离区项目",
                        steps=["定位隔离文件", "恢复至原路径", "更新清单"],
                        worker=lambda rep: cleaner.restore_quarantine_entry(batch_id, idx_int, reporter=rep),
                    )
                    self._send_json({"job_id": job.job_id, "job": job.to_dict(include_result=False)})
                elif path == "/api/jobs/purge":
                    if body.get("confirmed") is not True:
                        self._send_json({"error": "彻底清空隔离区必须二次确认"}, 400)
                        return
                    batch_id = str(body.get("batch_id") or "")
                    batch_dir = str(body.get("batch_dir") or "")
                    with state.lock:
                        cleaner = state.cleaner
                    job = state.jobs.start(
                        kind="purge",
                        title=f"彻底清空隔离批次 {batch_id}",
                        steps=["统计文件", "解除只读并逐个删除", "移除目录与复查"],
                        worker=lambda rep: cleaner.purge_quarantine_batch(batch_id, batch_dir=batch_dir, reporter=rep),
                    )
                    self._send_json({"job_id": job.job_id, "job": job.to_dict(include_result=False)})
                elif path.startswith("/api/jobs/") and path.endswith("/cancel"):
                    jid = path[len("/api/jobs/"):-len("/cancel")].strip("/")
                    ok = state.jobs.cancel(jid)
                    self._send_json({"ok": ok})
                # 兼容同步接口
                elif path == "/api/scan":
                    self._send_json(state.run_scan())
                elif path == "/api/preview-clean":
                    paths = [str(p) for p in body.get("paths", []) if isinstance(p, str)]
                    mode = str(body.get("mode") or state.config.delete_mode)
                    with state.lock:
                        rep = state.cleaner.execute(
                            paths, mode=mode, dry_run=True, allow_review=True,
                            fallback_to_quarantine=state.config.quarantine_fallback,
                            item_meta_map=state.last_scan_item_meta,
                        )
                    self._send_json(rep)
                elif path == "/api/clean":
                    if body.get("confirmed") is not True:
                        self._send_json({"error": "必须先经过用户二次确认"}, 400)
                        return
                    paths = [str(p) for p in body.get("paths", []) if isinstance(p, str)]
                    mode = str(body.get("mode") or state.config.delete_mode)
                    if mode == "permanent" and body.get("permanent_confirmed") is not True:
                        self._send_json({"error": "直接永久删除不可恢复，必须显式二次确认 (permanent_confirmed=true)"}, 400)
                        return
                    with state.lock:
                        rep = state.cleaner.execute(
                            paths, mode=mode, dry_run=False, allow_review=True,
                            fallback_to_quarantine=state.config.quarantine_fallback,
                            item_meta_map=state.last_scan_item_meta,
                        )
                    self._send_json(rep)
                elif path == "/api/reveal":
                    target = str(body.get("path") or "")
                    ok, msg = state.explorer.reveal_in_explorer(target)
                    self._send_json({"ok": ok, "message": msg})
                elif path == "/api/quarantine/restore":
                    batch_id = str(body.get("batch_id") or "")
                    idx = body.get("index")
                    idx_int = int(idx) if idx is not None else None
                    with state.lock:
                        res = state.cleaner.restore_quarantine_entry(batch_id, idx_int)
                    self._send_json(res)
                elif path == "/api/quarantine/purge":
                    if body.get("confirmed") is not True:
                        self._send_json({"error": "彻底清空隔离区必须二次确认"}, 400)
                        return
                    batch_id = str(body.get("batch_id") or "")
                    batch_dir = str(body.get("batch_dir") or "")
                    with state.lock:
                        res = state.cleaner.purge_quarantine_batch(batch_id, batch_dir=batch_dir)
                    self._send_json(res)
                elif path == "/api/config":
                    cfg = state.save_config(body)
                    self._send_json({"config": cfg.to_dict()})
                elif path == "/api/shutdown":
                    self._send_json({"ok": True, "message": "服务正在退出"})
                    if state.server is not None:
                        threading.Thread(target=state.server.shutdown, daemon=True).start()
                else:
                    self._send_json({"error": "Unknown API"}, 404)
            except Exception as e:
                self._send_json({"error": str(e)}, 500)

    return Handler


def launch_gui(workspace_dir: str, open_browser: bool = True, preferred_port: int = 0) -> None:
    state = CleanerAppState(workspace_dir=workspace_dir)
    handler = _make_handler(state)
    server = ThreadingHTTPServer(("127.0.0.1", preferred_port), handler)
    state.server = server
    state.port = server.server_address[1]
    url = f"http://127.0.0.1:{state.port}/"

    if open_browser:
        def _open() -> None:
            browser = _find_app_browser()
            if browser:
                try:
                    subprocess.Popen(
                        [browser, f"--app={url}", "--window-size=1320,860"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    return
                except OSError:
                    pass
            webbrowser.open(url)

        threading.Timer(0.25, _open).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
