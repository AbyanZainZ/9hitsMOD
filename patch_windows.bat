@echo off
setlocal
set "TARGET=%~1"
if "%TARGET%"=="" set "TARGET=D:\9HITS"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\patch_windows.ps1" -TargetDir "%TARGET%"
pause
