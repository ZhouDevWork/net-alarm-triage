$ErrorActionPreference = "Stop"
$exe = "D:\Program Files (x86)\Agent\net-alarm-triage\dist\网络告警根因分析Agent.exe"
$desktop = [Environment]::GetFolderPath("Desktop")
$lnk = Join-Path $desktop "网络告警根因分析 Agent.lnk"

if (-not (Test-Path $exe)) { throw "目标 exe 不存在：$exe" }

$shell = New-Object -ComObject WScript.Shell
$sc = $shell.CreateShortcut($lnk)
$sc.TargetPath = $exe
$sc.WorkingDirectory = Split-Path $exe -Parent
$sc.IconLocation = "$exe,0"
$sc.Description = "网络告警根因分析 Agent（只读分析，本机 127.0.0.1）"
$sc.WindowStyle = 1
$sc.Save()

$check = $shell.CreateShortcut($lnk)
Write-Output ("LNK     : " + $lnk)
Write-Output ("TARGET  : " + $check.TargetPath)
Write-Output ("WORKDIR : " + $check.WorkingDirectory)
Write-Output ("ICON    : " + $check.IconLocation)