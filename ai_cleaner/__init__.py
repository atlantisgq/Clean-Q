"""Clean-Q —— AI 桌面端保守清理与文件管理器。

目标软件：
- ChatGPT 桌面端 (OpenAI Codex / MSIX + ~/.codex + Documents\\Codex)
- 反重力桌面端 (Antigravity / ~/.gemini/antigravity + AppData)
- DeepSeek Harness (DSH / ~/.dsh + D:\\DeepSeek Harness* + Documents\\deepseek-harness)

特性：
- 真实多阶段进度条与安全取消（后台任务引擎 JobManager）
- 三段式保守分级审查（安全可清 / 谨慎审查 / 保护提示）
- 默认可恢复（Windows 回收站或同盘安全隔离区 + 一键还原）
- C / D 盘与三款软件目录面包屑浏览器、日期命名聚合视图、敏感文件预览拦截
"""

__app_name__ = "Clean-Q"
__version__ = "2.0.0"
