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
- **三种清理模式（仍受硬保护锁保护）**
  - 支持 **Windows 回收站**（`SHFileOperationW`，超限或失败时自动转入同盘安全隔离区）、**同盘安全隔离区**（C 盘位于 `_quarantine\`，D 盘位于 `D:\_CleanQ_Quarantine\`）以及 **直接永久删除（不可恢复）**（需显式二次确认；命令行需额外加 `--yes-permanent`）。
  - 每个隔离批次生成 `manifest.json`，支持单项/整批一键还原；每次清理自动执行存在性复查并写入 `logs\cleanup_*.json` 审计日志
- **安全本地架构**
  - 100% 离线、零外部 CDN、零内联脚本（严格 CSP）
  - 仅监听 `127.0.0.1` 随机端口，启用 `Host` / `Origin` 校验与高熵随机 CSRF Token

---

## 🚀 快速开始（从 0 到使用）

### 第 1 步：准备 Python 环境

- 系统要求：Windows 10 / 11
- 需要 **Python 3.10 或更高版本**（已在 Python 3.14 上实测）。
- 检查是否已安装：按 `Win + R`，输入 `cmd` 回车，再输入：
  ```cmd
  python --version
  ```
  如果显示 `Python 3.10.x` 或更高版本，直接跳到第 2 步。
- 如果提示未安装或跳出 Microsoft Store：
  1. 打开 Python 官网下载页：https://www.python.org/downloads/windows/
  2. 点击最新的 **Download Windows installer (64-bit)** 下载安装包。
  3. **重要**：打开安装包后，先勾选最底部的 **`Add python.exe to PATH`**，再点击 **Install Now** 完成安装。

### 第 2 步：下载 Clean-Q 到电脑

#### 方式 A：直接下载压缩包（最简单，无需安装 Git）
1. 打开本项目 GitHub 主页：https://github.com/atlantisgq/Clean-Q
2. 点击页面右上角绿色的 **`<> Code`** 按钮。
3. 在弹出的菜单中点击 **`Download ZIP`**。
4. 下载完成后，右键压缩包 **`Clean-Q-main.zip`** → 选择 **全部解压缩**，放到一个固定的文件夹（例如 `D:\Tools\Clean-Q` 或桌面；**不要**直接从压缩包里面双击运行）。

#### 方式 B：用 Git 克隆（适合开发者）
```powershell
git clone https://github.com/atlantisgq/Clean-Q.git
cd Clean-Q
```

### 第 3 步：（可选）安装进程检测依赖

不安装也能正常使用；安装后 Clean-Q 可以自动提醒你哪些软件正在运行、建议先关闭再清理网页缓存：

```powershell
# 在 Clean-Q 文件夹地址栏输入 cmd 或 powershell 回车，然后执行：
pip install -r requirements.txt
```

### 第 4 步：双击启动软件

进入解压后的 `Clean-Q` 文件夹，你会看到这两个启动文件：

- **图形界面（推荐）**：直接双击 **`Clean-Q.bat`**
  - 会无黑框自动启动一个独立的桌面应用窗口（优先使用 Microsoft Edge / Chrome 的独立窗口模式；如果没有，会自动在默认浏览器中打开）。
  - 如果 Windows 弹出「Windows 已保护你的电脑」或防火墙提示，点击 **更多信息 → 仍要运行**；程序仅监听本机 `127.0.0.1`，不会连接外网。
- **命令行模式**：双击 **`Clean-Q_命令行.bat`**（或按下方命令在终端运行）。

> **小提示**：首次使用清理某个软件的 **网页 / GPU 缓存** 前，建议先彻底退出该软件（例如 ChatGPT 桌面端、Antigravity、DeepSeek Harness），避免文件被占用而跳过。

### 第 5 步：第一次使用怎么点（完整流程）

1. **只读扫描**：打开窗口后会自动开始扫描（也可以随时点击右上角 **`开始扫描 / 重新扫描`**）。顶部会出现实时进度条，依次扫描 `ChatGPT / Codex`、`Antigravity`、`DeepSeek Harness` 与关联目录——**这一步全程只读，不会删除任何东西**。
2. **查看工作台总览**：扫描完成后可以看到三款软件各自有多少「安全可清」和「谨慎审查」空间，以及 C / D 盘剩余空间。
3. **进入「清理审查」**：
   - 先看 **`安全可清`** 标签页（绿色）：都是可自动重建缓存、空日期目录、更新安装包残留与超期日志，不触碰对话和交付物。可点击 **`仅勾选安全推荐项`**，或使用表头复选框 / **`全选当前列表`** 批量勾选（保护项自动跳过）。
   - 再看 **`谨慎审查`** 标签页（黄色）：过程性文件、临时脚本、旧版本残留（如 `.new-*`）**默认绝不勾选**。先点每行右侧的 **`浏览`**、**`预览`** 或 **`定位`** 确认确实不要，再手动勾选（如需全选，点击「全选当前列表」时会二次确认）。
   - **`保护提示`** 标签页（红色）：仅作提醒，引擎层硬禁止删除。
4. **选择清理方式并执行**：
   - 在底部操作栏下拉框选择 **`移至 Windows 回收站`**（推荐）、**`移至同盘安全隔离区`**（可在本软件内一键还原）或 **`直接永久删除（不可恢复）`**（跳过回收站与隔离区，会触发红色警示确认）。
   - 点击 **`校验并清理…`** → 弹出校验窗口查看清单与拦截情况 → 勾选「我已核对清单…」→ 点击 **`确认执行安全清理`**。
   - 执行过程中可以看到实时进度条、已释放空间以及每一项的状态；如需中途停止，点 **`安全停止`** 即可。
5. **查看日期文件与浏览 C / D 盘**：
   - 点左侧 **`目录浏览器`**，可按软件或盘符查看相关文件夹、隐藏项和文件，支持面包屑返回和只读安全预览。
   - 点左侧 **`日期文件`**，自动带进度条汇总所有以日期命名的目录和日志。
6. **误删了怎么恢复**：
   - 用回收站清理的：打开桌面 **回收站** → 右键 **`还原`**。
   - 用安全隔离区清理的：打开左侧 **`隔离区与日志`** → 点击 **`还原`** 或 **`整批还原`**。
7. **正常退出**：点击左下角 **`退出`** 按钮即可关闭桌面窗口并同时结束后台本地服务。

### 常见问题（FAQ）

- **双击 `Clean-Q.bat` 一闪而过没反应？**
  请先在终端输入 `python --version` 确认 Python 3.10+ 已正确安装并勾选了 `Add python.exe to PATH`，或者在 `Clean-Q` 文件夹中运行 `py -3 app.py gui` 查看报错信息。
- **会不会删掉我的聊天记录或最终生成的文件？**
  不会。所有 `sessions`、`conversations`、`transcript.jsonl`、`outputs` 交付目录、根目录文档及登录凭据都在代码层硬编码锁定，扫描界面只能只读查看，即使误操作也会被保护锁拦截。
- **提示某个缓存项「失败 / 被占用」怎么办？**
  说明对应软件（或它的后台进程）正在读写该缓存，退出该软件后再重新点击清理即可。

### 命令行模式（进阶）

双击 [`Clean-Q_命令行.bat`](Clean-Q_命令行.bat) 或直接运行：

```powershell
python app.py scan                                  # 只读扫描（带文本进度条）
python app.py scan --export md --out report.md      # 导出 Markdown 报告（支持 md / json / csv）
python app.py date-files                            # 聚合查看日期命名文件与目录
python app.py clean                                 # 预览安全级推荐项（默认不执行删除）
python app.py clean --apply                         # 将安全级推荐项移入 Windows 回收站
python app.py clean --mode quarantine --apply                 # 移入同盘安全隔离区
python app.py clean --mode permanent --apply --yes-permanent  # 直接永久删除（不可恢复，需显式确认）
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
