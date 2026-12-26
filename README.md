# Clean-Q

**Offline, conservative, and recoverable junk cleaner & file explorer for Windows AI desktop apps:**

- **ChatGPT Desktop / OpenAI Codex** (MSIX package `OpenAI.Codex_*`, `~/.codex`, `Documents\Codex`)
- **Antigravity Desktop** (`~/.gemini/antigravity`, `%APPDATA%\Antigravity`, `%LOCALAPPDATA%\antigravity-updater`)
- **DeepSeek Harness (DSH)** (`~/.dsh`, `%APPDATA%\@deepseek-ai\dsh-desktop`, `Documents\deepseek-harness`, install leftovers like `DeepSeek Harness.new-{GUID}`)

专为 **ChatGPT 桌面端（OpenAI Codex）**、**反重力桌面端（Antigravity）** 与 **DeepSeek Harness（DSH）** 打造的**离线、保守、可恢复**垃圾清理与文件管理器。

> **核心承诺**：零数据上传 · 不强杀进程 · 默认可恢复（回收站 / 同盘隔离区）· 硬编码保护全部对话历史与最终交付文件。

---

## ✨ 功能亮点

- **全流程真实进度条与安全取消**
  - 全盘只读扫描（多阶段步骤条：`读取元数据 → ChatGPT/Codex → Antigravity → DSH → 汇总`、平滑百分比、已耗时、当前检查项）
  - 日期命名文件聚合索引
  - 三态一体化清理弹窗：`清理前安全校验 → 最终二次确认 → 逐项实时清理进度 → 复查结果摘要`
  - 支持在安全检查点停止任务，绝不中断正在移动的单个文件
- **三段式保守分级审查**
  - **🟢 安全可清**：可自动重建的 Chromium / GPU / Shader 缓存、空日期目录、已完成的更新器与 MSIX 框架安装包缓存、超期沙盒日志与写入中断 `.bak.tmp-*`。
  - **🟡 谨慎审查（默认绝不勾选）**：过程性文件（`scratch` / `work`）、临时脚本（`.py` / `.js` / `.mjs` / `.ps1` 等）、更新中断残留的旧版本安装目录（`.new-{GUID}`）、大型远程目录缓存、旧本地端口 `IndexedDB`。
  - **🔴 保护提示（引擎层硬禁止删除）**：
    - 全部对话历史（`.codex\sessions`、`archived_sessions`、`conversations`、`conversations_archive`、`brain\<id>\.system_generated\logs\*.jsonl`、`.dsh\sessions`、`attachments`）
    - 全部最终交付物（`Documents\Codex\*\*\outputs`、`brain\<id>\*.md`、`Documents\deepseek-harness`）
    - 数据库、认证凭据与登录态（`*.sqlite`、`conversation_summaries.db`、`auth.json`、`.credentials.yaml`、`config.toml`、`Local Storage`、`Network`）
    - 当前活跃会话、核心程序与运行时、系统目录、盘符根目录、符号链接 / NTFS 联接点，以及包含受保护后代的父目录
- **文件浏览器与日期命名聚合视图**
  - 可点击面包屑导航，统一浏览三款软件及 C 盘 / D 盘相关文件夹与隐藏项
  - 集中索引所有以日期命名的文件夹、日志与任务目录，自动关联只读会话标题（兼容 Antigravity `conversation_summaries.db`、Codex `state_5.sqlite` 及 DSH 目录名 `~XXXX` 解码）
  - 文本 / 脚本安全预览自动拦截敏感凭据（如 `auth.json`、`.credentials.yaml`）与二进制文件
- **默认可恢复机制**
  - 支持 **Windows 回收站**（`SHFileOperationW`，超限或失败时自动转入同盘安全隔离区）或 **同盘安全隔离区**（C 盘位于 `_quarantine\`，D 盘位于 `D:\_CleanQ_Quarantine\`）
  - 每个隔离批次生成 `manifest.json`，支持单项/整批一键还原；每次清理自动执行存在性复查并写入 `logs\cleanup_*.json` 审计日志
- **安全本地架构**
  - 100% 离线、零外部 CDN、零内联脚本（严格 CSP）
  - 仅监听 `127.0.0.1` 随机端口，启用 `Host` / `Origin` 校验与高熵随机 CSRF Token

---

## 🚀 快速开始

### 环境要求

- Windows 10 / 11
- Python 3.10+（已在 Python 3.14 上实测）
- 可选依赖：`psutil>=5.9`（用于检测运行中的软件进程；未安装也可正常降级使用）

```powershell
pip install -r requirements.txt
```

### 启动桌面窗口（推荐）

双击运行 [`Clean-Q.bat`](Clean-Q.bat)（无黑框，自动优先使用 Edge/Chrome `--app=` 独立桌面窗口模式启动；不可用时回退系统默认浏览器）。

### 命令行模式

双击 [`Clean-Q_命令行.bat`](Clean-Q_命令行.bat) 或直接运行：

```powershell
python app.py scan                                  # 只读扫描（带文本进度条）
python app.py scan --export md --out report.md      # 导出 Markdown 报告（支持 md / json / csv）
python app.py date-files                            # 聚合查看日期命名文件与目录
python app.py clean                                 # 预览安全级推荐项（默认不执行删除）
python app.py clean --apply                         # 将安全级推荐项移入 Windows 回收站
python app.py clean --mode quarantine --apply       # 移入同盘安全隔离区
python app.py quarantine                            # 查看安全隔离区批次
python app.py restore <batch_id>                    # 还原指定隔离区批次
```

---

## 📁 项目结构

```text
Clean-Q/
├── ai_cleaner/
│   ├── models.py        # 数据模型与分级常量
│   ├── safety.py        # 硬保护锁、敏感文件屏蔽、活跃进程与联接点防护
│   ├── metadata.py      # 只读会话元数据解析（副本打开，不锁源数据库）
│   ├── rules.py         # 三款软件动态路径发现与保守分级规则
│   ├── scanner.py       # 多阶段进度扫描器与去重统计
│   ├── explorer.py      # 面包屑目录浏览器、日期聚合与安全只读预览
│   ├── cleaner.py       # 回收站 / 同盘隔离区 / 复查校验 / 一键还原
│   ├── jobs.py          # 线程安全异步任务与进度管理引擎
│   ├── exporter.py      # Markdown / JSON / CSV 报告导出
│   ├── server.py        # 本地安全 HTTP 服务与任务 API
│   ├── cli.py           # 命令行入口（含实时文本进度条）
│   └── web/             # 100% 离线桌面前端（HTML / CSS / JS）
├── tests/
│   └── test_cleanq.py   # 隔离沙盒自动化单元测试
├── app.py               # 统一启动入口
├── Clean-Q.bat          # Windows 一键无黑框启动器
├── Clean-Q_命令行.bat    # Windows 命令行启动器
├── THIRD_PARTY_NOTICES.md
└── LICENSE
```

---

## 🧪 运行测试

```powershell
python -m unittest discover -s tests -v
```

所有测试均在 `tempfile.TemporaryDirectory()` 隔离沙盒中运行，不会触碰本机真实文件。

---

## 🙏 开源引用与致谢

本项目全部源码为独立编写，未拷贝第三方受限源码或非商业素材，仅参考并致谢以下开源仓库与社区经验（详见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)）：

| 仓库 | 引用内容（设计思路 / 经验） | 协议说明 |
| --- | --- | --- |
| [IamRamgarhia/AICacheCleaner](https://github.com/IamRamgarhia/AICacheCleaner) | 三色安全分级模型、100% 离线隐私定位、默认回收站校验及 AI 缓存目录分类思路 | 请见上游仓库（GitHub SPDX 检测为 `NOASSERTION`） |
| [BISTU-guheihei/DSH-SessionManager](https://github.com/BISTU-guheihei/DSH-SessionManager) | DeepSeek Harness 外部独立清理模式、可恢复回收站机制、活跃会话保护与清理后复查思路（未包含其图标等非代码素材） | 请见上游仓库（GitHub SPDX 检测为 `NOASSERTION`） |
| [openai/codex](https://github.com/openai/codex) | 社区 Issue 中关于临时文件（如 `Q*.tmp`）、MSIX 运行时框架缓存残留及日期目录结构的排查经验 | `Apache-2.0` |

> `ChatGPT`、`Codex`、`OpenAI`、`Antigravity`、`Google`、`DeepSeek Harness` 等名称均归各自权利人所有。本项目为独立开源工具，与上述厂商无隶属或背书关系。

---

## 📄 许可证

本项目基于 [MIT License](LICENSE) 开源（Copyright © 2026 atlantisgq）。
