@echo off
setlocal
set "TARGET=%~1"
if "%TARGET%"=="" set "TARGET=D:\9HITS"
if exist "%TARGET%\may.orig.exe" (
    move /y "%TARGET%\may.orig.exe" "%TARGET%\may.exe"
    echo [OK] Restored may.exe in %TARGET%
) else (
    echo [INFO] may.orig.exe not found in %TARGET%
)
pause
