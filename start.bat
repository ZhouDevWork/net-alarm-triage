@echo off
setlocal
chcp 65001 >nul

rem ============================================================
rem  网络告警多 Agent 排查流水线 - 启动脚本 (Windows)
rem  用法：双击 = 查看帮助；start.bat run --alarms samples\alarms.json ... --out out
rem  仅只读分析：不连接设备、不执行命令、不修改任何配置
rem ============================================================

cd /d "%~dp0"

set "PY="
set "PYARG="
if exist "%~dp0.venv\Scripts\python.exe" set "PY=%~dp0.venv\Scripts\python.exe"
if not defined PY if exist "%~dp0..\.venv\Scripts\python.exe" set "PY=%~dp0..\.venv\Scripts\python.exe"
if not defined PY (
    where py >nul 2>nul
    if not errorlevel 1 (
        set "PY=py"
        set "PYARG=-3"
    )
)
if not defined PY (
    where python >nul 2>nul
    if not errorlevel 1 set "PY=python"
)
if not defined PY (
    echo [错误] 未找到 Python 解释器。
    echo         请先在本项目目录或上一级目录创建 .venv 虚拟环境，
    echo         或安装 Python 3.9 及以上版本后重试。
    pause
    exit /b 2
)

if "%~1"=="" (
    echo 用法示例：
    echo   start.bat selftest
    echo   start.bat run --alarms samples\alarms.json --meta samples\meta.json --devices samples\device_output.json --out out
    echo   start.bat check-cmd "display interface brief" --vendor huawei
    echo.
    "%PY%" %PYARG% run.py --help
    pause
    exit /b 0
)

"%PY%" %PYARG% run.py %*
exit /b %errorlevel%