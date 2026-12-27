"""命令行入口（Clean-Q，附带实时文本进度条）。"""

from __future__ import annotations

import argparse
import os
import sys

from .cleaner import CleanEngine
from .explorer import FileExplorer
from .exporter import export_csv, export_json, export_markdown, format_size
from .jobs import JobManager
from .models import CleanerConfig, RISK_SAFE
from .scanner import SCAN_STEPS, Scanner
from .safety import EnvironmentPaths
from .server import launch_gui


def _print_bar(pct: float, phase: str) -> None:
    width = 24
    filled = int(round(max(0.0, min(100.0, pct)) / 100.0 * width))
    bar = "█" * filled + "░" * (width - filled)
    sys.stdout.write(f"\r[{bar}] {pct:5.1f}%  {phase[:46]:<46}")
    sys.stdout.flush()


def main(argv: list[str] | None = None, workspace_dir: str = "") -> int:
    if not workspace_dir:
        workspace_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    parser = argparse.ArgumentParser(
        prog="clean-q",
        description="Clean-Q —— AI 桌面端保守清理与文件管理器（含实时进度条）",
    )
    sub = parser.add_subparsers(dest="cmd")

    p_gui = sub.add_parser("gui", help="启动 Clean-Q 离线桌面窗口界面（默认）")
    p_gui.add_argument("--no-browser", action="store_true")
    p_gui.add_argument("--port", type=int, default=0)

    p_scan = sub.add_parser("scan", help="执行只读扫描并显示进度")
    p_scan.add_argument("--days", type=int, default=7)
    p_scan.add_argument("--export", choices=["md", "json", "csv"], default="")
    p_scan.add_argument("--out", default="")

    sub.add_parser("date-files", help="聚合查看所有以日期命名的文件/文件夹")

    p_clean = sub.add_parser("clean", help="清理推荐【安全级】项目（默认 dry-run 预览）")
    p_clean.add_argument("--days", type=int, default=7)
    p_clean.add_argument("--mode", choices=["recycle", "quarantine", "permanent"], default="recycle")
    p_clean.add_argument("--apply", action="store_true")
    p_clean.add_argument("--yes-permanent", action="store_true", help="使用 permanent 模式时必须额外传入以确认不可恢复删除")

    sub.add_parser("quarantine", help="查看 Clean-Q 安全隔离区批次")

    p_r = sub.add_parser("restore", help="从 Clean-Q 安全隔离区还原指定批次")
    p_r.add_argument("batch_id")

    args = parser.parse_args(argv)
    cmd = args.cmd or "gui"

    if cmd == "gui":
        launch_gui(workspace_dir, open_browser=not args.no_browser, preferred_port=args.port)
        return 0

    env = EnvironmentPaths.from_system(workspace_dir=workspace_dir)
    if cmd == "scan":
        cfg = CleanerConfig(retention_days=max(0, args.days))
        sc = Scanner(env, cfg)
        jm = JobManager()
        job = jm.start(kind="scan", title="scan", steps=SCAN_STEPS, worker=lambda r: sc.scan(reporter=r))
        while True:
            st_j = jm.get(job.job_id)
            if not st_j:
                break
            _print_bar(st_j["percent"], st_j["phase"])
            if st_j["status"] != "running":
                print()
                break
            import time
            time.sleep(0.1)
        res = jm.get(job.job_id)["result"]
        st = res["stats"]
        print(f"扫描时间: {res['scanned_at']}")
        print(f"安全可清: {st['safe_count']} 项 ({format_size(st['safe_bytes'])}) | 推荐勾选: {st['recommended_count']} 项 ({format_size(st['recommended_bytes'])})")
        print(f"谨慎审查: {st['review_count']} 项 ({format_size(st['review_bytes'])}) | 保护提示: {st['protected_notice_count']} 项")
        if args.export:
            content = export_markdown(res) if args.export == "md" else (export_json(res) if args.export == "json" else export_csv(res))
            if args.out:
                with open(args.out, "w", encoding="utf-8") as f:
                    f.write(content)
                print(f"已导出报告至: {args.out}")
            else:
                print("\n" + content)
        return 0

    if cmd == "date-files":
        sc = Scanner(env)
        exp = FileExplorer(env, sc.policy, sc.meta)
        res = exp.scan_date_named_items()
        print(f"共发现 {res['count']} 个日期命名项（空目录 {res['empty_count']} | 安全 {res['safe_count']} | 审查 {res['review_count']} | 保护 {res['protected_count']}）")
        for e in res["entries"][:80]:
            print(f"  [{e['risk']:9}] {format_size(e['size_bytes']):>10}  {e['path']}")
        return 0

    if cmd == "clean":
        cfg = CleanerConfig(retention_days=max(0, args.days), delete_mode=args.mode)
        sc = Scanner(env, cfg)
        res = sc.scan()
        targets = [it["path"] for it in res["items"] if it["risk"] == RISK_SAFE and it["recommended"]]
        eng = CleanEngine(env, sc.policy, base_data_dir=workspace_dir)
        do_apply = args.apply
        if args.mode == "permanent" and do_apply and not args.yes_permanent:
            print("安全拦截：--mode permanent 属于不可恢复永久删除，需额外传入 --yes-permanent 才会执行；已回退为预览模式。")
            do_apply = False
        rep = eng.execute(targets, mode=args.mode, dry_run=not do_apply, allow_review=False)
        tag = "【预览模式】" if rep["dry_run"] else "【已执行】"
        print(f"{tag} 请求 {rep['total_requested']} 项 | 成功 {rep['succeeded']} | 拦截 {rep['skipped']} | 失败 {rep['failed']} | 空间 {format_size(rep['reclaimed_bytes'])}")
        return 0

    if cmd == "quarantine":
        sc = Scanner(env)
        eng = CleanEngine(env, sc.policy, base_data_dir=workspace_dir)
        batches = eng.list_quarantine_batches()
        if not batches:
            print("Clean-Q 安全隔离区为空。")
            return 0
        for b in batches:
            print(f"批次 {b['batch_id']} | {b['created_at']} | 盘符 {b['drive']} | 未还原 {b['active_count']} 项 ({format_size(b['total_bytes'])})")
        return 0

    if cmd == "restore":
        sc = Scanner(env)
        eng = CleanEngine(env, sc.policy, base_data_dir=workspace_dir)
        rep = eng.restore_quarantine_entry(args.batch_id)
        print(f"已还原 {rep['restored']} 项。")
        for err in rep["errors"]:
            print("  错误:", err)
        return 0

    return 0
