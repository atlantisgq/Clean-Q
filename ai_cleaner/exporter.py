"""扫描报告导出（Markdown / JSON / CSV）。"""

from __future__ import annotations

import csv
import io
import json
from typing import Any


def format_size(n: int | None) -> str:
    if n is None:
        return "—"
    v = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if v < 1024.0 or unit == "TB":
            return f"{v:.0f} B" if unit == "B" else f"{v:.2f} {unit}"
        v /= 1024.0
    return f"{n} B"


def export_markdown(scan_result: dict[str, Any]) -> str:
    stats = scan_result.get("stats", {})
    lines = [
        "# AI 桌面端垃圾清理扫描报告",
        "",
        f"- 扫描时间：{scan_result.get('scanned_at', '')}",
        f"- 安全可清：{stats.get('safe_count', 0)} 项，合计 **{format_size(stats.get('safe_bytes', 0))}**",
        f"- 谨慎审查：{stats.get('review_count', 0)} 项，合计 **{format_size(stats.get('review_bytes', 0))}**",
        f"- 受保护提示：{stats.get('protected_notice_count', 0)} 项（只读，绝不自动删除）",
        f"- 日期命名项：{stats.get('date_named_count', 0)} 项 | 脚本项：{stats.get('script_count', 0)} 项 | 空目录：{stats.get('empty_dir_count', 0)} 项",
        "",
        "## 各软件统计",
        "",
        "| 软件 | 运行中 | 安全可清 | 谨慎审查 | 合计可评估 |",
        "|---|---|---|---|---|",
    ]
    for app_key, info in stats.get("by_app", {}).items():
        lines.append(
            f"| {info['label']} | {'是' if info['running'] else '否'} "
            f"| {format_size(info['safe_bytes'])} ({info['safe_count']} 项) "
            f"| {format_size(info['review_bytes'])} ({info['review_count']} 项) "
            f"| {format_size(info['total_reclaimable_bytes'])} |"
        )
    lines.extend([
        "",
        "## 明细清单",
        "",
        "| 等级 | 软件 | 分类 | 名称 | 大小 | 文件数 | 修改时间 | 路径 | 说明 |",
        "|---|---|---|---|---:|---:|---|---|---|",
    ])
    badge = {"safe": "🟢 安全", "review": "🟡 审查", "protected": "🔴 保护"}
    for it in scan_result.get("items", []):
        lines.append(
            f"| {badge.get(it['risk'], it['risk'])} | {it.get('app_label', '')} | {it.get('category', '')} "
            f"| {it.get('title', '').replace('|', '｜')} | {format_size(it.get('size_bytes'))} "
            f"| {it.get('file_count', 0)} | {it.get('mtime_str', '')} "
            f"| `{it.get('path', '')}` | {it.get('reason', '').replace('|', '｜')} |"
        )
    lines.append("")
    return "\n".join(lines)


def export_json(scan_result: dict[str, Any]) -> str:
    return json.dumps(scan_result, ensure_ascii=False, indent=2)


def export_csv(scan_result: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["等级", "软件", "分类", "名称", "大小(字节)", "大小", "文件数", "修改时间", "盘符", "标签", "路径", "说明"])
    for it in scan_result.get("items", []):
        writer.writerow([
            it.get("risk_label", ""),
            it.get("app_label", ""),
            it.get("category", ""),
            it.get("title", ""),
            it.get("size_bytes", 0),
            format_size(it.get("size_bytes")),
            it.get("file_count", 0),
            it.get("mtime_str", ""),
            it.get("drive", ""),
            ",".join(it.get("tags", [])),
            it.get("path", ""),
            it.get("reason", ""),
        ])
    return "\ufeff" + buf.getvalue()  # UTF-8 BOM 方便 Excel 直接双击打开不乱码
