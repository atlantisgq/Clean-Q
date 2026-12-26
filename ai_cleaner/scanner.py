"""支持实时多阶段进度与安全取消的全量只读扫描器。"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from .jobs import ProgressReporter
from .metadata import MetadataStore
from .models import (
    APP_ANTIGRAVITY,
    APP_CODEX,
    APP_DSH,
    APP_LABELS,
    APP_SYSTEM,
    CleanerConfig,
    CleanupItem,
    RISK_PROTECTED,
    RISK_REVIEW,
    RISK_SAFE,
)
from .rules import (
    discover_app_roots,
    scan_antigravity_items,
    scan_codex_items,
    scan_dsh_items,
    scan_related_items,
)
from .safety import EnvironmentPaths, SafetyPolicy, detect_running_apps


SCAN_STEPS = [
    "读取元数据与运行状态",
    "扫描 ChatGPT / Codex",
    "扫描 Antigravity",
    "扫描 DeepSeek Harness",
    "关联目录与统计汇总",
]


class Scanner:
    def __init__(self, env: EnvironmentPaths, config: CleanerConfig | None = None):
        self.env = env
        self.config = config or CleanerConfig()
        self.meta = MetadataStore(env)
        self.policy = SafetyPolicy(env, active_conversation_ids=self.meta.active_antigravity_ids())

    def refresh_context(self) -> None:
        self.meta.refresh()
        self.policy = SafetyPolicy(self.env, active_conversation_ids=self.meta.active_antigravity_ids())

    def scan(self, reporter: ProgressReporter | None = None) -> dict[str, Any]:
        import threading

        def report(
            *,
            pct: float,
            phase: str,
            item: str = "",
            step_idx: int = 0,
            found: int = 0,
        ) -> None:
            if reporter is not None:
                reporter.check_cancelled()
                reporter.update(
                    percent=pct,
                    phase=phase,
                    current_item=item,
                    step_index=step_idx,
                    done=step_idx,
                    total=len(SCAN_STEPS),
                    counters={"found_items": found},
                )

        def run_with_ticker(fn, start_pct: float, cap_pct: float, phase: str, item: str, step_idx: int, found_base: int):
            """在耗时较长的单软件目录扫描期间平滑推进子进度，完成后立刻跃至目标值。"""
            done_evt = threading.Event()
            box: dict[str, Any] = {}

            def _tick() -> None:
                cur = start_pct
                while not done_evt.wait(0.18):
                    if reporter is not None and reporter.cancelled:
                        break
                    # 渐近推进到 cap_pct 之前，避免提前到 100%
                    cur = cur + (cap_pct - cur) * 0.14
                    if reporter is not None:
                        reporter.update(
                            percent=cur,
                            phase=phase,
                            current_item=item,
                            step_index=step_idx,
                            counters={"found_items": found_base},
                        )

            th = threading.Thread(target=_tick, daemon=True)
            th.start()
            try:
                box["res"] = fn()
            finally:
                done_evt.set()
                th.join(timeout=0.5)
            return box.get("res", [])

        report(pct=6, phase="正在读取会话元数据与检测运行进程…", item="conversation_summaries.db / state_5.sqlite / DSH sessions", step_idx=0)
        self.refresh_context()
        running = detect_running_apps()
        roots = discover_app_roots(self.env, self.config)

        items: list[CleanupItem] = []

        # Step 1: Codex / ChatGPT
        report(pct=16, phase="正在扫描 ChatGPT 桌面端 (Codex)…", item="MSIX 框架缓存、.codex 隐藏文件、Documents\\Codex 日期目录", step_idx=1, found=len(items))
        codex_items = run_with_ticker(
            lambda: scan_codex_items(self.env, self.policy, self.meta, self.config, bool(running.get(APP_CODEX))),
            16, 41, "正在扫描 ChatGPT 桌面端 (Codex)…", "MSIX 缓存 / .codex / Documents\\Codex", 1, len(items),
        )
        items.extend(codex_items)
        report(pct=42, phase="ChatGPT / Codex 扫描完成", item=f"发现 {len(codex_items)} 项", step_idx=1, found=len(items))

        # Step 2: Antigravity
        report(pct=45, phase="正在扫描反重力桌面端 (Antigravity)…", item="Electron 缓存、更新器、brain/*/scratch 与历史图片提示", step_idx=2, found=len(items))
        ag_items = run_with_ticker(
            lambda: scan_antigravity_items(self.env, self.policy, self.meta, self.config, bool(running.get(APP_ANTIGRAVITY))),
            45, 67, "正在扫描反重力桌面端 (Antigravity)…", "Electron 缓存 / 更新器 / brain/*/scratch", 2, len(items),
        )
        items.extend(ag_items)
        report(pct=68, phase="Antigravity 扫描完成", item=f"发现 {len(ag_items)} 项", step_idx=2, found=len(items))

        # Step 3: DeepSeek Harness
        report(pct=71, phase="正在扫描 DeepSeek Harness (DSH)…", item="D 盘旧版本残留、更新缓存、Electron 缓存与 .dsh 缓存", step_idx=3, found=len(items))
        dsh_items = run_with_ticker(
            lambda: scan_dsh_items(self.env, self.policy, self.meta, self.config, bool(running.get(APP_DSH))),
            71, 85, "正在扫描 DeepSeek Harness (DSH)…", "D 盘旧版本残留 / 更新缓存 / .dsh", 3, len(items),
        )
        items.extend(dsh_items)
        report(pct=86, phase="DeepSeek Harness 扫描完成", item=f"发现 {len(dsh_items)} 项", step_idx=3, found=len(items))

        # Step 4: Related & stats
        report(pct=90, phase="正在检查关联目录并去重汇总…", item="CC Switch / C·D 盘相关路径与空间构成计算", step_idx=4, found=len(items))
        items.extend(scan_related_items(self.env, self.policy, self.config))

        dedup: dict[str, CleanupItem] = {}
        for it in items:
            key = it.path.lower()
            if key not in dedup:
                dedup[key] = it
        result_items = list(dedup.values())

        risk_order = {RISK_SAFE: 0, RISK_REVIEW: 1, RISK_PROTECTED: 2}
        result_items.sort(key=lambda x: (risk_order.get(x.risk, 9), -x.size_bytes, x.title.lower()))

        stats = self._compute_stats(result_items, running)
        if reporter is not None:
            reporter.update(
                percent=100,
                phase="扫描完成",
                current_item=f"共发现 {len(result_items)} 项（全程只读）",
                step_index=len(SCAN_STEPS) - 1,
                done=len(SCAN_STEPS),
                total=len(SCAN_STEPS),
                counters={
                    "found_items": len(result_items),
                    "safe_bytes": stats["safe_bytes"],
                    "review_bytes": stats["review_bytes"],
                },
            )

        return {
            "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "config": self.config.to_dict(),
            "running_apps": running,
            "metadata_summary": self.meta.summary(),
            "roots": [r.to_dict() for r in roots],
            "items": [it.to_dict() for it in result_items],
            "stats": stats,
        }

    def _compute_stats(self, items: list[CleanupItem], running: dict[str, list[str]]) -> dict[str, Any]:
        safe_items = [i for i in items if i.risk == RISK_SAFE]
        review_items = [i for i in items if i.risk == RISK_REVIEW]
        prot_items = [i for i in items if i.risk == RISK_PROTECTED]
        rec_items = [i for i in safe_items if i.recommended]

        def unique_sum(subset: list[CleanupItem]) -> int:
            paths = sorted({i.path.lower() for i in subset}, key=len)
            kept: list[str] = []
            by_path = {i.path.lower(): i.size_bytes for i in subset}
            total = 0
            for p in paths:
                if any(p.startswith(k.rstrip("\\/") + "\\") for k in kept):
                    continue
                kept.append(p)
                total += by_path[p]
            return total

        by_app: dict[str, dict[str, Any]] = {}
        for app_key in (APP_CODEX, APP_ANTIGRAVITY, APP_DSH, APP_SYSTEM):
            sub = [i for i in items if i.app == app_key]
            safe_sub = [i for i in sub if i.risk == RISK_SAFE]
            rev_sub = [i for i in sub if i.risk == RISK_REVIEW]
            by_app[app_key] = {
                "label": APP_LABELS[app_key],
                "running": bool(running.get(app_key)),
                "processes": running.get(app_key, []),
                "safe_count": len(safe_sub),
                "safe_bytes": unique_sum(safe_sub),
                "review_count": len(rev_sub),
                "review_bytes": unique_sum(rev_sub),
                "total_reclaimable_bytes": unique_sum(safe_sub + rev_sub),
                "item_count": len(sub),
            }

        by_drive: dict[str, int] = {}
        for drive in sorted({i.drive for i in safe_items + review_items if i.drive}):
            d_sub = [i for i in safe_items + review_items if i.drive == drive]
            by_drive[drive] = unique_sum(d_sub)

        return {
            "total_items": len(items),
            "safe_count": len(safe_items),
            "safe_bytes": unique_sum(safe_items),
            "recommended_count": len(rec_items),
            "recommended_bytes": unique_sum(rec_items),
            "review_count": len(review_items),
            "review_bytes": unique_sum(review_items),
            "protected_notice_count": len(prot_items),
            "date_named_count": sum(1 for i in items if i.is_date_named),
            "script_count": sum(1 for i in items if i.is_script),
            "hidden_count": sum(1 for i in items if i.is_hidden),
            "empty_dir_count": sum(1 for i in items if i.is_empty),
            "by_app": by_app,
            "by_drive": by_drive,
        }
