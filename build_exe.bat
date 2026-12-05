@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

rem 定位解释器：优先本仓库 .venv，其次上级 .venv，最后 py / python
set "PY=%~dp0.venv\Scripts\python.exe"
if exist "%PY%" goto found
set "PY=%~dp0..\.venv\Scripts\python.exe"
if exist "%PY%" goto found
where py >nul 2>nul
if %errorlevel%==0 (
    set "PY=py -3"
    goto found
)
set "PY=python"

:found
echo [1/3] 检查 PyInstaller…
%PY% -m PyInstaller --version >nul 2>nul
if errorlevel 1 (
    echo 未安装 PyInstaller，正在安装（仅构建用，不影响运行时零依赖）…
    %PY% -m pip install pyinstaller
    if errorlevel 1 (
        echo 安装失败，请检查网络或手动执行：%PY% -m pip install pyinstaller
        pause
        exit /b 1
    )
)

echo [2/3] 准备干净配置（绝不把 secrets.local.json 打进 exe）…
if exist build\config-clean rmdir /s /q build\config-clean
mkdir build\config-clean
copy /y config\rules.json build\config-clean\ >nul
copy /y config\commands.json build\config-clean\ >nul
copy /y config\models.json build\config-clean\ >nul

echo [3/3] 打包一键启动 exe…
%PY% -m PyInstaller --noconfirm --clean --onefile ^
  --name "网络告警根因分析Agent" ^
  --add-data "build\config-clean;config" ^
  --add-data "samples;samples" ^
  --add-data "nat\web\static;nat\web\static" ^
  launcher.py
if errorlevel 1 (
    echo 打包失败。
    pause
    exit /b 1
)

echo.
echo 完成：dist\网络告警根因分析Agent.exe
echo 把 exe 与 config\、samples\ 放在同一目录即可双击启动。
echo 提示：exe 内只含默认规则，Key 请在页面「模型设置」中填写。
pause