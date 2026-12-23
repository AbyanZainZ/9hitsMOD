@echo off
setlocal
set "TARGET=%~1"
if "%TARGET%"=="" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\patch_windows.ps1"
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\patch_windows.ps1" -TargetDir "%TARGET%"
)
pause
