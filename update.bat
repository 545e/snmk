@echo off
rem SNMK - one-click update and restart.
rem Extra PowerShell switches can be passed through, e.g.:
rem   update.bat -RunTests
rem   update.bat -SkipPull -NoBrowser
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0update.ps1" %*
set "CODE=%ERRORLEVEL%"
echo.
if not "%CODE%"=="0" (
    echo [!] Update and restart failed with exit code %CODE%.
) else (
    echo [OK] Update and restart completed.
)
pause
exit /b %CODE%
