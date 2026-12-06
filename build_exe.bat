@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

rem 构建期脚本：定位解释器 → 装 PyInstaller/paramiko → 打一键启动 exe。
rem 注意：本文件必须保持 CRLF；且所有 %PY% 用法都要加引号，
rem 因为路径里可能含 "Program Files (x86)"，未加引号会让 cmd 把括号当成分组。
set "PY=%~dp0.venv\Scripts\python.exe"
if exist "%PY%" goto found
set "PY=%~dp0..\.venv\Scripts\python.exe"
if exist "%PY%" goto found
where py >nul 2>nul
if not errorlevel 1 goto use_py_launcher
set "PY=python"
goto found

:use_py_launcher
set "PY=py -3"
goto found

:found
echo [1/3] 检查 PyInstaller…
"%PY%" -m PyInstaller --version >nul 2>nul
if not errorlevel 1 goto have_pyinstaller
echo 未安装 PyInstaller，正在安装（仅构建期需要，不影响运行）…
"%PY%" -m pip install pyinstaller
if errorlevel 1 goto pip_failed
:have_pyinstaller

echo [1.5/3] 确认采集依赖 paramiko（仅「设备采集」页需要）…
"%PY%" -c "import paramiko" 2>nul
if not errorlevel 1 goto have_paramiko
"%PY%" -m pip install "paramiko>=3.4"
if errorlevel 1 goto pip_failed
:have_paramiko

echo [2/3] 准备干净配置（绝不把 secrets.local.json 打进 exe）…
if exist build\config-clean rmdir /s /q build\config-clean
mkdir build\config-clean
copy /y config\rules.json build\config-clean\ >nul
copy /y config\commands.json build\config-clean\ >nul
copy /y config\models.json build\config-clean\ >nul
if exist config\limits.json copy /y config\limits.json build\config-clean\ >nul
if exist config\devices.example.json copy /y config\devices.example.json build\config-clean\ >nul

echo [3/3] 打包一键启动 exe…
"%PY%" -m PyInstaller --noconfirm --clean --onefile ^
  --name "网络告警根因分析Agent" ^
  --add-data "build\config-clean;config" ^
  --add-data "samples;samples" ^
  --add-data "CHANGELOG.md;." ^
  --add-data "nat\web\static;nat\web\static" ^
  launcher.py
if errorlevel 1 goto build_failed

echo.
echo 完成：dist\网络告警根因分析Agent.exe
echo 把 exe 放到任意可写目录双击启动即可（首次启动会自动生成 config\）。
echo 提示：exe 内不含任何 Key 或设备密码；首次启动请用控制台/日志中的随机密码登录，
echo 并到「模型设置」填写自己的 API Key。
pause
exit /b 0

:build_failed
echo 打包失败。
pause
exit /b 1

:pip_failed
echo 依赖安装失败，请检查网络，或手动执行："pip install pyinstaller paramiko"
pause
exit /b 1