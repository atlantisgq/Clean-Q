"""安全清理执行引擎（支持逐条实时进度、安全检查点取消、回收站/隔离区与一键还原）。"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import stat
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


def _win_extended_path(p: str) -> str:
    """在 Windows 下强制返回 \\\\?\\ 扩展长度路径，彻底避免深层文件超过 MAX_PATH(260) 失败。"""
    n = norm_path(p)
    if os.name != "nt":
        return n
    if n.startswith("\\\\?\\"):
        return n
    if n.startswith("\\\\"):
        return "\\\\?\\UNC\\" + n[2:]
    return "\\\\?\\" + n


def _clear_readonly_attrs(path_ext: str) -> None:
    """解除 Windows 只读 / 隐藏 / 系统属性，解决 .git 对象等只读文件 WinError 5 无法删除的问题。"""
    if os.name == "nt":
        try:
            FILE_ATTRIBUTE_NORMAL = 0x80
            ctypes.windll.kernel32.SetFileAttributesW(path_ext, FILE_ATTRIBUTE_NORMAL)
        except Exception:
            pass
    try:
        os.chmod(path_ext, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass


def _explain_delete_error(exc: BaseException) -> str:
    winerr = getattr(exc, "winerror", None)
    if winerr == 32:
        return "文件正在被其他程序占用（WinError 32），请关闭占用程序后重试"
    if winerr == 5:
        return "拒绝访问 / 权限不足（WinError 5），可能被只读策略或程序锁定"
    if winerr in (3, 206):
        return "路径过长或父目录已不存在"
    if winerr == 145:
        return "目录非空（内部仍有未能删除的文件）"
    if isinstance(exc, PermissionError):
        return f"权限不足或文件被占用：{exc}"
    return str(exc)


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


def _force_delete_path(target_path: str) -> tuple[bool, int, int, list[dict[str, str]], str]:
    """彻底删除单个文件或目录（强制 \\\\?\\ 长路径、解除只读属性、自底向上删除且不跟随符号链接）。

    返回 (verified_gone, deleted_files, total_files, failed_details, summary_message)。
    """
    npath = norm_path(target_path)
    t_ext = _win_extended_path(npath)
    if not os.path.exists(t_ext) and not os.path.islink(t_ext):
        return True, 0, 0, [], "目标已不存在"

    # 单个文件或链接
    if os.path.isfile(t_ext) or os.path.islink(t_ext):
        try:
            os.unlink(t_ext)
            return True, 1, 1, [], "已直接永久删除"
        except PermissionError:
            _clear_readonly_attrs(t_ext)
            try:
                os.unlink(t_ext)
                return True, 1, 1, [], "已直接永久删除"
            except Exception as exc:
                reason = _explain_delete_error(exc)
                return False, 0, 1, [{"path": npath, "reason": reason}], f"永久删除失败：{reason}"
        except Exception as exc:
            reason = _explain_delete_error(exc)
            return False, 0, 1, [{"path": npath, "reason": reason}], f"永久删除失败：{reason}"

    # 目录：自底向上删除
    all_files: list[str] = []
    all_dirs: list[str] = []
    for cur, dirs, files in os.walk(t_ext, topdown=False, followlinks=False):
        for fn in files:
            all_files.append(os.path.join(cur, fn))
        all_dirs.append(cur)

    deleted_files = 0
    failed_details: list[dict[str, str]] = []
    for fp in all_files:
        display_p = fp[4:] if fp.startswith("\\\\?\\") else fp
        try:
            os.unlink(fp)
            deleted_files += 1
        except PermissionError:
            _clear_readonly_attrs(fp)
            try:
                os.unlink(fp)
                deleted_files += 1
            except Exception as exc:
                if len(failed_details) < 30:
                    failed_details.append({"path": display_p, "reason": _explain_delete_error(exc)})
        except FileNotFoundError:
            deleted_files += 1
        except Exception as exc:
            if len(failed_details) < 30:
                failed_details.append({"path": display_p, "reason": _explain_delete_error(exc)})

    for dp in all_dirs:
        display_d = dp[4:] if dp.startswith("\\\\?\\") else dp
        try:
            os.rmdir(dp)
        except PermissionError:
            _clear_readonly_attrs(dp)
            try:
                os.rmdir(dp)
            except Exception as exc:
                if len(failed_details) < 30:
                    failed_details.append({"path": display_d, "reason": _explain_delete_error(exc)})
        except FileNotFoundError:
            pass
        except OSError as exc:
            if os.path.exists(dp) and len(failed_details) < 30:
                failed_details.append({"path": display_d, "reason": _explain_delete_error(exc)})

    gone = not os.path.exists(t_ext)
    if gone:
        return True, deleted_files, len(all_files), failed_details, f"已直接永久删除（{deleted_files} 个文件）"
    first_reason = failed_details[0]["reason"] if failed_details else "部分文件未能删除"
    return False, deleted_files, len(all_files), failed_details, f"永久删除未完全成功（失败 {len(failed_details)} 处：{first_reason}）"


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

    def get_quarantine_roots_info(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for r in self._all_quarantine_roots():
            if os.path.isdir(r) or r == self._quarantine_root_for_drive(get_drive(self.base_data_dir)):
                out.append({
                    "drive": get_drive(r),
                    "path": r,
                    "exists": os.path.isdir(r),
                })
        return out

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
        if mode not in ("recycle", "quarantine", "permanent"):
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
                mode_desc = (
                    "直接永久删除（不可恢复！）"
                    if mode == "permanent"
                    else ("Windows 回收站" if mode == "recycle" else "同盘安全隔离区")
                )
                row = {
                    "path": npath,
                    "status": "preview",
                    "method": mode,
                    "size_bytes": sz,
                    "file_count": fc,
                    "message": f"【预览】将{mode_desc}",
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

            if mode == "permanent":
                done, _df, _tf, _fd, msg = _force_delete_path(npath)
            elif mode == "recycle":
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

            verified_gone = not os.path.exists(_win_extended_path(npath))
            if done and not verified_gone:
                time.sleep(0.15)
                verified_gone = not os.path.exists(_win_extended_path(npath))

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
                    if not os.path.isdir(_win_extended_path(bdir)):
                        continue
                    mf_path = os.path.join(bdir, "manifest.json")
                    if os.path.isfile(_win_extended_path(mf_path)):
                        try:
                            data = json.loads(Path(_win_extended_path(mf_path)).read_text(encoding="utf-8"))
                            entries = data.get("entries", [])
                            active_entries = [
                                e for e in entries
                                if not e.get("restored") and os.path.exists(_win_extended_path(e.get("quarantine_path", "")))
                            ]
                            data["batch_dir"] = bdir
                            data["drive"] = data.get("drive") or get_drive(bdir)
                            data["has_manifest"] = True
                            data["total_bytes"] = sum(e.get("size_bytes", 0) for e in active_entries)
                            data["active_count"] = len(active_entries)
                            data["all_restored"] = len(entries) > 0 and all(e.get("restored") for e in entries)
                            data["is_orphan_empty"] = (len(active_entries) == 0 and not data["all_restored"])
                            batches.append(data)
                        except Exception:
                            batches.append({
                                "batch_id": bname,
                                "created_at": "",
                                "drive": get_drive(bdir),
                                "batch_dir": bdir,
                                "has_manifest": True,
                                "entries": [],
                                "total_bytes": 0,
                                "active_count": 0,
                                "all_restored": False,
                                "is_orphan_empty": True,
                                "corrupt_manifest": True,
                            })
                    else:
                        # 无 manifest.json 的残留目录也展示出来，方便用户定位或彻底清空
                        batches.append({
                            "batch_id": bname,
                            "created_at": "",
                            "drive": get_drive(bdir),
                            "batch_dir": bdir,
                            "has_manifest": False,
                            "entries": [],
                            "total_bytes": 0,
                            "active_count": 0,
                            "all_restored": False,
                            "is_orphan_empty": True,
                        })
            except OSError:
                continue
        batches.sort(key=lambda b: b.get("created_at", "") or b.get("batch_id", ""), reverse=True)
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
            if not os.path.isfile(_win_extended_path(mf_path)):
                continue
            data = json.loads(Path(_win_extended_path(mf_path)).read_text(encoding="utf-8"))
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
            qp_ext = _win_extended_path(qp)
            op_ext = _win_extended_path(op)
            if not os.path.exists(qp_ext):
                errors.append(f"隔离文件已不存在：{qp}")
                continue
            if os.path.exists(op_ext):
                errors.append(f"原位置已存在同名文件/目录，跳过覆盖：{op}")
                continue
            try:
                os.makedirs(_win_extended_path(os.path.dirname(op)), exist_ok=True)
                try:
                    os.replace(qp_ext, op_ext)
                except OSError:
                    shutil.move(qp_ext, op_ext)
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

    def purge_quarantine_batch(
        self,
        batch_id: str,
        batch_dir: str = "",
        reporter: ProgressReporter | None = None,
    ) -> dict[str, Any]:
        """彻底清空指定的隔离区批次（兼容 Windows 超长路径 \\\\?\\ 与只读属性解除，自底向上删除并复查）。"""
        safe_bid = os.path.basename(batch_id)
        if not safe_bid or safe_bid in (".", ".."):
            return {
                "batch_id": batch_id,
                "removed": 0,
                "deleted_files": 0,
                "failed_count": 1,
                "errors": ["无效的批次 ID"],
                "error_details": [],
                "batch_dir": batch_dir,
                "verified_gone": False,
            }

        target_dirs: list[str] = []
        allowed_roots = [norm_path(r) for r in self._all_quarantine_roots()]
        if batch_dir:
            cand = norm_path(batch_dir)
            if any(os.path.dirname(cand).lower() == ar.lower() and os.path.basename(cand) == safe_bid for ar in allowed_roots):
                if os.path.isdir(_win_extended_path(cand)):
                    target_dirs.append(cand)
        if not target_dirs:
            for ar in allowed_roots:
                cand = norm_path(os.path.join(ar, safe_bid))
                if os.path.dirname(cand).lower() == ar.lower() and os.path.isdir(_win_extended_path(cand)):
                    target_dirs.append(cand)

        if not target_dirs:
            return {
                "batch_id": safe_bid,
                "removed": 0,
                "deleted_files": 0,
                "failed_count": 0,
                "errors": [],
                "error_details": [],
                "batch_dir": batch_dir,
                "verified_gone": True,
            }

        if reporter is not None:
            reporter.update(percent=3.0, phase="正在统计待清空文件…", current_item=target_dirs[0])

        # 先收集所有文件与目录（自底向上），不跟随符号链接/Junction
        all_files: list[str] = []
        all_dirs: list[str] = []
        for tdir in target_dirs:
            t_ext = _win_extended_path(tdir)
            for cur, dirs, files in os.walk(t_ext, topdown=False, followlinks=False):
                for fn in files:
                    all_files.append(os.path.join(cur, fn))
                all_dirs.append(cur)

        total_ops = max(1, len(all_files) + len(all_dirs))
        done_ops = 0
        deleted_files = 0
        failed_details: list[dict[str, str]] = []
        errors: list[str] = []
        cancelled = False

        # 第 1 步：删除所有文件（遇到只读属性自动解除后重试）
        for fp in all_files:
            if reporter is not None and reporter.cancelled:
                cancelled = True
                break
            display_p = fp[4:] if fp.startswith("\\\\?\\") else fp
            if reporter is not None and (done_ops % 25 == 0 or done_ops == 0):
                reporter.update(
                    percent=5.0 + (done_ops / total_ops) * 85.0,
                    phase=f"正在彻底删除文件 ({deleted_files}/{len(all_files)})",
                    current_item=display_p,
                    done=done_ops,
                    total=total_ops,
                    counters={"deleted_files": deleted_files, "failed_count": len(failed_details)},
                )
            try:
                os.unlink(fp)
                deleted_files += 1
            except PermissionError:
                _clear_readonly_attrs(fp)
                try:
                    os.unlink(fp)
                    deleted_files += 1
                except Exception as exc:
                    reason = _explain_delete_error(exc)
                    if len(failed_details) < 30:
                        failed_details.append({"path": display_p, "reason": reason})
                    if len(errors) < 10:
                        errors.append(f"{os.path.basename(display_p)}：{reason}")
            except FileNotFoundError:
                deleted_files += 1
            except Exception as exc:
                reason = _explain_delete_error(exc)
                if len(failed_details) < 30:
                    failed_details.append({"path": display_p, "reason": reason})
                if len(errors) < 10:
                    errors.append(f"{os.path.basename(display_p)}：{reason}")
            done_ops += 1

        # 第 2 步：自底向上删除所有目录
        if not cancelled:
            for dp in all_dirs:
                if reporter is not None and reporter.cancelled:
                    cancelled = True
                    break
                display_d = dp[4:] if dp.startswith("\\\\?\\") else dp
                try:
                    os.rmdir(dp)
                except PermissionError:
                    _clear_readonly_attrs(dp)
                    try:
                        os.rmdir(dp)
                    except Exception as exc:
                        reason = _explain_delete_error(exc)
                        if len(failed_details) < 30:
                            failed_details.append({"path": display_d, "reason": reason})
                        if len(errors) < 10:
                            errors.append(f"{os.path.basename(display_d)}：{reason}")
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    # 仅对确实仍存在的非空/被占用目录记错
                    if os.path.exists(dp):
                        reason = _explain_delete_error(exc)
                        if len(failed_details) < 30:
                            failed_details.append({"path": display_d, "reason": reason})
                        if len(errors) < 10:
                            errors.append(f"{os.path.basename(display_d)}：{reason}")
                done_ops += 1
                if reporter is not None and done_ops % 40 == 0:
                    reporter.update(
                        percent=5.0 + (done_ops / total_ops) * 90.0,
                        phase="正在移除空目录…",
                        current_item=display_d,
                        done=done_ops,
                        total=total_ops,
                        counters={"deleted_files": deleted_files, "failed_count": len(failed_details)},
                    )

        removed = sum(1 for tdir in target_dirs if not os.path.exists(_win_extended_path(tdir)))
        verified_gone = all(not os.path.exists(_win_extended_path(tdir)) for tdir in target_dirs)

        if reporter is not None:
            reporter.update(
                percent=100.0 if not cancelled else reporter._job.percent,
                phase="已彻底清空" if verified_gone else ("已停止（仍有残留）" if cancelled else "部分文件未能删除"),
                current_item=target_dirs[0] if not verified_gone else f"已删除 {deleted_files} 个文件",
                done=total_ops if verified_gone else done_ops,
                total=total_ops,
                counters={"deleted_files": deleted_files, "failed_count": len(failed_details)},
            )

        return {
            "batch_id": safe_bid,
            "batch_dir": target_dirs[0],
            "removed": removed,
            "deleted_files": deleted_files,
            "total_files": len(all_files),
            "failed_count": len(failed_details),
            "errors": errors,
            "error_details": failed_details,
            "verified_gone": verified_gone,
            "cancelled": cancelled,
        }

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
