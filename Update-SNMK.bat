@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set "PYTHON=python"
where python >nul 2>&1 || set "PYTHON=py"
if exist "venv\Scripts\python.exe" set "PYTHON=venv\Scripts\python.exe"
(
    "%PYTHON%" update_snmk.py
    if errorlevel 1 (
        echo Update or restart failed. Review the message above.
        pause
        exit /b 1
    )
    exit /b 0
)
