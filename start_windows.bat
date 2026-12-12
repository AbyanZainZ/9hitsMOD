@echo off
setlocal
cd /d "%~dp0"
if not exist "bin\ninehits-mod.exe" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\setup_bins_windows.ps1"
)
if not exist "bin\xray.exe" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\setup_bins_windows.ps1"
)
start "" "http://127.0.0.1:8899"
"bin\ninehits-mod.exe" --base-dir "%~dp0"
