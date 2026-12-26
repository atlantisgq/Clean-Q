"""安全清理执行引擎（支持逐条实时进度、安全检查点取消、回收站/隔离区与一键还原）。"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import time
import uuid
from ctypes import wintypes
from datetime import datetime
from pathlib import Path
from typing import Any

from .jobs import ProgressReporter
from .rules import _dir_stats
from .safety import EnvironmentPaths, SafetyPolicy, get_drive, long_path, norm_path


FO_DELETE = 3
FOF_SILENT = 0x0004
FOF_NOCONFIRMATION = 0x0010
FOF_ALLOWUNDO = 0x0040
FOF_NOERRORUI = 0x0400


class _SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("wFunc", wintypes.UINT),
        ("pFrom", wintypes.LPCWSTR),
        ("pTo", wintypes.LPCWSTR),
        ("fFlags", ctypes.c_uint16),
        ("fAnyOperationsAborted", wintypes.BOOL),
        ("hNameMappings", ctypes.c_void_p),
        ("lpszProgressTitle", wintypes.LPCWSTR),
    ]


def send_to_recycle_bin(path: str) -> tuple[bool, str]:
    if os.name != "nt":
        return False, "非 Windows 环境不支持系统回收站"
    npath = norm_path(path)
    if len(npath) >= 255:
        return False, "路径超过 Windows 回收站接口长度限制，建议改用安全隔离区"
    op = _SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    op.pFrom = npath + "\0\0"
    op.pTo = None
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    op.fAnyOperationsAborted = False
    op.hNameMappings = None
    op.lpszProgressTitle = None
    try:
        res = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
        if res == 0 and not op.fAnyOperationsAborted:
            return True, "已移入 Windows 回收站"
        return False, f"回收站操作返回错误码 {res}（可能正在被占用或超出回收站容量）"
    except Exception as e:
        return False, f"调用回收站接口异常：{e}"


class CleanEngine:
    def __init__(self, env: EnvironmentPaths, policy: SafetyPolicy, base_data_dir: str = ""):
        self.env = env
        self.policy = policy
        if base_data_dir:
            self.base_data_dir = norm_path(base_data_dir)
        elif env.workspace_dir:
            self.base_data_dir = env.workspace_dir
        else:
            self.base_data_dir = norm_path(os.path.join(env.localappdata, "Clean-Q"))
        self.logs_dir = os.path.join(self.base_data_dir, "logs")
        os.makedirs(self.logs_dir, exist_ok=True)

    def _quarantine_root_for_drive(self, drive: str) -> str:
        d_up = drive.upper()
        ws_drive = get_drive(self.base_data_dir)
        if not d_up or d_up == ws_drive:
            return os.path.join(self.base_data_dir, "_quarantine")
        return os.path.join(f"{d_up}\\", "_CleanQ_Quarantine")

    def _all_quarantine_roots(self) -> list[str]:
        roots = [self._quarantine_root_for_drive(get_drive(self.base_data_dir))]
        if self.env.d_drive:
            for folder in ("_CleanQ_Quarantine", "_AICleaner_V2_Quarantine", "_AICleaner_Quarantine"):
                dr = os.path.join(f"{get_drive(self.env.d_drive)}\\", folder)
                if dr not in roots:
                    roots.append(dr)
        return roots

    def _safe_move_to_quarantine(self, src_path: str, batch_id: str, index: int) -> tuple[bool, str, str]:
        npath = norm_path(src_path)
        drive = get_drive(npath)
        q_root = self._quarantine_root_for_drive(drive)
        batch_dir = os.path.join(q_root, batch_id)
        os.makedirs(batch_dir, exist_ok=True)
        base_name = os.path.basename(npath) or f"item_{index}"
        dest = os.path.join(batch_dir, f"{index:03d}_{base_name}")
        try:
            os.replace(long_path(npath), long_path(dest))
            return True, dest, "已移入安全隔离区（可一键还原）"
        except OSError:
            try:
                shutil.move(long_path(npath), long_path(dest))
                return True, dest, "已移入安全隔离区（可一键还原）"
            except Exception as e:
                return False, "", f"移入隔离区失败：{e}（可能文件被占用）"

    def _write_batch_manifest(self, batch_dir: str, manifest: dict[str, Any]) -> None:
        os.makedirs(batch_dir, exist_ok=True)
        mf = os.path.join(batch_dir, "manifest.json")
        with open(mf, "w", encoding="utf-8") as f:
            json.dump(manifest, f, ensure_ascii=False, indent=2)

    def _write_audit_log(self, report: dict[str, Any]) -> str:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        lp = os.path.join(self.logs_dir, f"cleanup_{ts}_{uuid.uuid4().hex[:6]}.json")
        with open(lp, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        return lp

    def execute(
        self,
        paths: list[str],
        *,
        mode: str = "recycle",
        dry_run: bool = True,
        allow_review: bool = True,
        fallback_to_quarantine: bool = True,
        item_meta_map: dict[str, dict[str, Any]] | None = None,
        reporter: ProgressReporter | None = None,
    ) -> dict[str, Any]:
        if mode not in ("recycle", "quarantine"):
            mode = "recycle"
        item_meta_map = item_meta_map or {}
        batch_id = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]

        normed: list[str] = []
        seen: set[str] = set()
        for raw in paths:
            n = norm_path(raw)
            k = n.lower()
            if k not in seen:
                seen.add(k)
                normed.append(n)
        normed.sort(key=len)
        filtered: list[str] = []
        for n in normed:
            if any(n.lower().startswith(p.lower().rstrip("\\/") + "\\") for p in filtered):
                continue
            filtered.append(n)

        total = len(filtered)
        results: list[dict[str, Any]] = []
        quarantine_manifests: dict[str, dict[str, Any]] = {}
        reclaimed_bytes = 0
        succeeded = 0
        skipped = 0
        failed = 0
        cancelled = False

        if reporter is not None:
            reporter.update(
                percent=2.0 if total else 100.0,
                phase="正在逐项执行安全校验…" if dry_run else "正在安全处理所选项目…",
                current_item=f"共 {total} 项",
                done=0,
                total=total,
                counters={"succeeded": 0, "skipped": 0, "failed": 0, "reclaimed_bytes": 0},
            )

        for idx, npath in enumerate(filtered, start=1):
            if reporter is not None and reporter.cancelled:
                cancelled = True
                for rem in filtered[idx - 1:]:
                    results.append({
                        "path": rem,
                        "status": "cancelled",
                        "method": "none",
                        "size_bytes": 0,
                        "message": "已取消，未处理此项",
                        "verified_gone": False,
                    })
                break

            if reporter is not None:
                reporter.update(
                    percent=((idx - 1) / max(1, total)) * 96.0 + 2.0,
                    phase=f"正在{'校验' if dry_run else '处理'} ({idx}/{total})",
                    current_item=npath,
                    done=idx - 1,
                    total=total,
                )

            meta = item_meta_map.get(npath.lower(), {})
            ok, reason = self.policy.validate_deletable(npath, allow_review=allow_review)
            if not ok:
                skipped += 1
                row = {
                    "path": npath,
                    "status": "blocked",
                    "method": "none",
                    "size_bytes": 0,
                    "file_count": 0,
                    "message": reason,
                    "verified_gone": False,
                }
                results.append(row)
                if reporter is not None:
                    reporter.update(
                        percent=(idx / max(1, total)) * 98.0,
                        done=idx,
                        total=total,
                        counters={"succeeded": succeeded, "skipped": skipped, "failed": failed, "reclaimed_bytes": reclaimed_bytes},
                        item_event=row,
                    )
                continue

            sz, fc, _, _ = _dir_stats(npath)
            if dry_run:
                succeeded += 1
                reclaimed_bytes += sz
                row = {
                    "path": npath,
                    "status": "preview",
                    "method": mode,
                    "size_bytes": sz,
                    "file_count": fc,
                    "message": f"【预览】将移入{'Windows 回收站' if mode == 'recycle' else '同盘安全隔离区'}",
                    "verified_gone": False,
                }
                results.append(row)
                if reporter is not None:
                    reporter.update(
                        percent=(idx / max(1, total)) * 98.0,
                        done=idx,
                        total=total,
                        counters={"succeeded": succeeded, "skipped": skipped, "failed": failed, "reclaimed_bytes": reclaimed_bytes},
                        item_event=row,
                    )
                continue

            done = False
            used_method = mode
            q_dest = ""
            msg = ""

            if mode == "recycle":
                done, msg = send_to_recycle_bin(npath)
                if not done and fallback_to_quarantine:
                    q_ok, q_dest, q_msg = self._safe_move_to_quarantine(npath, batch_id, idx)
                    if q_ok:
                        done = True
                        used_method = "quarantine_fallback"
                        msg = f"回收站未接收（{msg}），已自动转为{q_msg}"
                    else:
                        msg = f"{msg}；自动转隔离区亦失败：{q_msg}"
            else:
                done, q_dest, msg = self._safe_move_to_quarantine(npath, batch_id, idx)

            verified_gone = not os.path.exists(long_path(npath))
            if done and not verified_gone:
                time.sleep(0.15)
                verified_gone = not os.path.exists(long_path(npath))

            if done and verified_gone:
                succeeded += 1
                reclaimed_bytes += sz
                status = "cleaned"
                if q_dest:
                    q_root = self._quarantine_root_for_drive(get_drive(npath))
                    bdir = os.path.join(q_root, batch_id)
                    mf = quarantine_manifests.setdefault(bdir, {
                        "batch_id": batch_id,
                        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        "drive": get_drive(npath),
                        "entries": [],
                    })
                    mf["entries"].append({
                        "index": idx,
                        "original_path": npath,
                        "quarantine_path": q_dest,
                        "size_bytes": sz,
                        "file_count": fc,
                        "app": meta.get("app", ""),
                        "title": meta.get("title", os.path.basename(npath)),
                        "risk": meta.get("risk", ""),
                        "restored": False,
                    })
            else:
                failed += 1
                status = "failed"
                if done and not verified_gone:
                    msg += "（校验发现原路径仍存在，可能有程序正在写入）"

            row = {
                "path": npath,
                "status": status,
                "method": used_method,
                "quarantine_path": q_dest,
                "size_bytes": sz,
                "file_count": fc,
                "message": msg,
                "verified_gone": verified_gone,
            }
            results.append(row)
            if reporter is not None:
                reporter.update(
                    percent=(idx / max(1, total)) * 98.0,
                    done=idx,
                    total=total,
                    counters={"succeeded": succeeded, "skipped": skipped, "failed": failed, "reclaimed_bytes": reclaimed_bytes},
                    item_event=row,
                )

        for bdir, mf in quarantine_manifests.items():
            self._write_batch_manifest(bdir, mf)

        report = {
            "batch_id": batch_id,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "dry_run": dry_run,
            "cancelled": cancelled,
            "mode": mode,
            "total_requested": total,
            "succeeded": succeeded,
            "skipped": skipped,
            "failed": failed,
            "reclaimed_bytes": reclaimed_bytes,
            "results": results,
        }
        if not dry_run:
            log_path = self._write_audit_log(report)
            report["audit_log"] = log_path
        if reporter is not None:
            reporter.update(
                percent=100.0 if not cancelled else reporter._job.percent,
                phase="已安全取消" if cancelled else ("校验预览完成" if dry_run else "清理完成并已复查"),
                counters={"succeeded": succeeded, "skipped": skipped, "failed": failed, "reclaimed_bytes": reclaimed_bytes},
            )
        return report

    def list_quarantine_batches(self) -> list[dict[str, Any]]:
        batches: list[dict[str, Any]] = []
        for q_root in self._all_quarantine_roots():
            if not os.path.isdir(q_root):
                continue
            try:
                for bname in sorted(os.listdir(q_root), reverse=True):
                    bdir = os.path.join(q_root, bname)
                    mf_path = os.path.join(bdir, "manifest.json")
                    if not os.path.isfile(mf_path):
                        continue
                    try:
                        data = json.loads(Path(mf_path).read_text(encoding="utf-8"))
                        data["batch_dir"] = bdir
                        data["total_bytes"] = sum(
                            e.get("size_bytes", 0)
                            for e in data.get("entries", [])
                            if not e.get("restored") and os.path.exists(long_path(e.get("quarantine_path", "")))
                        )
                        data["active_count"] = sum(
                            1
                            for e in data.get("entries", [])
                            if not e.get("restored") and os.path.exists(long_path(e.get("quarantine_path", "")))
                        )
                        batches.append(data)
                    except Exception:
                        continue
            except OSError:
                continue
        batches.sort(key=lambda b: b.get("created_at", ""), reverse=True)
        return batches

    def restore_quarantine_entry(
        self,
        batch_id: str,
        index: int | None = None,
        reporter: ProgressReporter | None = None,
    ) -> dict[str, Any]:
        restored = 0
        errors: list[str] = []
        targets: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        for q_root in self._all_quarantine_roots():
            bdir = os.path.join(q_root, os.path.basename(batch_id))
            mf_path = os.path.join(bdir, "manifest.json")
            if not os.path.isfile(mf_path):
                continue
            data = json.loads(Path(mf_path).read_text(encoding="utf-8"))
            for entry in data.get("entries", []):
                if index is not None and entry.get("index") != index:
                    continue
                if entry.get("restored"):
                    continue
                targets.append((bdir, data, entry))

        total = len(targets)
        changed_dirs: dict[str, dict[str, Any]] = {}
        for i, (bdir, data, entry) in enumerate(targets, start=1):
            if reporter is not None:
                reporter.check_cancelled()
                reporter.update(
                    percent=((i - 1) / max(1, total)) * 96.0 + 2.0,
                    phase=f"正在还原 ({i}/{total})",
                    current_item=entry.get("original_path", ""),
                    done=i - 1,
                    total=total,
                )
            qp = entry.get("quarantine_path", "")
            op = entry.get("original_path", "")
            if not os.path.exists(long_path(qp)):
                errors.append(f"隔离文件已不存在：{qp}")
                continue
            if os.path.exists(long_path(op)):
                errors.append(f"原位置已存在同名文件/目录，跳过覆盖：{op}")
                continue
            try:
                os.makedirs(os.path.dirname(op), exist_ok=True)
                try:
                    os.replace(long_path(qp), long_path(op))
                except OSError:
                    shutil.move(long_path(qp), long_path(op))
                entry["restored"] = True
                entry["restored_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                restored += 1
                changed_dirs[bdir] = data
            except Exception as e:
                errors.append(f"还原失败 {op}: {e}")

        for bdir, data in changed_dirs.items():
            self._write_batch_manifest(bdir, data)
        if reporter is not None:
            reporter.update(percent=100.0, phase="还原完成", done=total, total=total, counters={"restored": restored})
        return {"restored": restored, "errors": errors}

    def purge_quarantine_batch(self, batch_id: str) -> dict[str, Any]:
        removed = 0
        errors: list[str] = []
        safe_bid = os.path.basename(batch_id)
        if not safe_bid or safe_bid in (".", ".."):
            return {"removed": 0, "errors": ["无效的批次 ID"]}
        for q_root in self._all_quarantine_roots():
            bdir = norm_path(os.path.join(q_root, safe_bid))
            if not os.path.isdir(bdir):
                continue
            if os.path.dirname(bdir).lower() != norm_path(q_root).lower():
                errors.append("安全拦截：非法隔离区路径")
                continue
            try:
                shutil.rmtree(long_path(bdir))
                removed += 1
            except Exception as e:
                errors.append(f"清空失败 {bdir}: {e}")
        return {"removed": removed, "errors": errors}

    def list_audit_logs(self, limit: int = 30) -> list[dict[str, Any]]:
        logs: list[dict[str, Any]] = []
        if not os.path.isdir(self.logs_dir):
            return logs
        try:
            for name in sorted(os.listdir(self.logs_dir), reverse=True)[:limit]:
                if not name.endswith(".json"):
                    continue
                fp = os.path.join(self.logs_dir, name)
                try:
                    data = json.loads(Path(fp).read_text(encoding="utf-8"))
                    data["log_file"] = fp
                    logs.append(data)
                except Exception:
                    continue
        except OSError:
            pass
        return logs
