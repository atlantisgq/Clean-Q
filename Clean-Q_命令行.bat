@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "PY="
if exist "%LOCALAPPDATA%\Programs\Python\Python314\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python314\python.exe"
if not defined PY set "PY=py -3"
echo ================================================================
echo  Clean-Q —— AI 桌面端保守清理与文件管理器（命令行模式）
echo ================================================================
echo 常用命令:
echo   scan                               只读扫描（含进度条）
echo   scan --export md --out report.md   导出 Markdown 扫描报告
echo   date-files                         查看所有日期命名的文件/文件夹
echo   clean                              预览【安全级】推荐项（不实际删除）
echo   clean --apply                      将安全级推荐项移入回收站
echo   clean --mode quarantine --apply    移入同盘安全隔离区
echo   quarantine                         查看安全隔离区批次
echo   restore ^<batch_id^>                 还原指定隔离区批次
echo   gui                                打开 Clean-Q 桌面界面
echo.
if "%~1"=="" (
    %PY% "%~dp0app.py" scan
    echo.
    pause
) else (
    %PY% "%~dp0app.py" %*
)
