@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "PYW="
if exist "%LOCALAPPDATA%\Programs\Python\Python314\pythonw.exe" set "PYW=%LOCALAPPDATA%\Programs\Python\Python314\pythonw.exe"
if not defined PYW (
    for /f "delims=" %%I in ('where pythonw 2^>nul') do (
        echo %%I | find /i "WindowsApps" >nul || set "PYW=%%I"
    )
)
if defined PYW (
    start "" "%PYW%" "%~dp0app.py" gui
    exit /b 0
)
py -3 "%~dp0app.py" gui
if errorlevel 1 (
    echo 未检测到可用 Python 3，请确认已安装 Python 3.10+。
    pause
)
