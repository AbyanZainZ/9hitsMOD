@echo off
setlocal
set "TARGET=%~1"
if "%TARGET%"=="" set "TARGET=D:\9HITS"
if exist "%TARGET%\may.orig.exe" (
    move /y "%TARGET%\may.orig.exe" "%TARGET%\may.exe"
    if exist "%TARGET%\adblock-plugin" rmdir /s /q "%TARGET%\adblock-plugin"
    echo [OK] Restored may.exe and removed adblock-plugin in %TARGET%
) else (
    echo [INFO] may.orig.exe not found in %TARGET%
)
pause
