@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"
title SNMK - Installation and Setup

echo ===================================================
echo   SNMK - Autonomous Cyber Tool Suite Installer
echo ===================================================
echo.

:: Detect Python executable
set "SYS_PY="
python --version >nul 2>&1
if %errorlevel% equ 0 (
    set "SYS_PY=python"
) else (
    py -3 --version >nul 2>&1
    if %errorlevel% equ 0 (
        set "SYS_PY=py -3"
    ) else (
        python3 --version >nul 2>&1
        if %errorlevel% equ 0 (
            set "SYS_PY=python3"
        )
    )
)

if "%SYS_PY%"=="" (
    echo [-] Python 3 was not found in your Windows PATH!
    echo [WARN] Please install Python 3.10+ from https://www.python.org/downloads/
    echo [WARN] IMPORTANT: Check "Add Python to PATH" during installation.
    echo.
    pause
    exit /b 1
)

echo [+] System Python detected:
%SYS_PY% --version
echo.

:: Setup virtual environment if not present
if not exist "venv\Scripts\python.exe" (
    echo [+] Creating virtual environment in .\venv ...
    %SYS_PY% -m venv venv
    if %errorlevel% neq 0 (
        echo [WARN] Warning: Could not create virtual environment. Installing to current Python environment.
        set "PY_CMD=%SYS_PY%"
    ) else (
        set "PY_CMD=venv\Scripts\python.exe"
    )
) else (
    echo [+] Existing virtual environment detected.
    set "PY_CMD=venv\Scripts\python.exe"
)

:: Initialize .env if missing
if not exist ".env" (
    if exist ".env.example" (
        echo [+] Initializing default .env from .env.example...
        copy ".env.example" ".env" >nul 2>&1
    )
)

:: Upgrade pip
echo [+] Upgrading pip in environment...
%PY_CMD% -m pip install --upgrade pip

:: Install dependencies
echo [+] Installing SWA dependencies from requirements.txt...
%PY_CMD% -m pip install -r requirements.txt
if %errorlevel% neq 0 (
    echo.
    echo [-] Dependency installation encountered an issue.
    echo [WARN] Try running manually: %PY_CMD% -m pip install -r requirements.txt
    pause
    exit /b 1
)

:: Register swa console command locally
echo [+] Registering snmk / swa CLI command in environment...
%PY_CMD% -c "import pyvips, piexif, typst, pypdf; pyvips.Image.black(1, 1).jpegsave_buffer(); typst.compile(b'SNMK', ignore_system_fonts=True)"
if errorlevel 1 exit /b 1
%PY_CMD% -m pip install -e .

set "CLI_STATUS=registered"
if %errorlevel% neq 0 (
    set "CLI_STATUS=unavailable"
    echo.
    echo [WARN] Editable package registration failed - the application itself is still usable.
    echo [WARN] This usually happens while a SNMK server is running and holds the package files.
    echo [WARN] Stop it first, then retry manually: %PY_CMD% -m pip install -e .
    echo.
)
echo ===================================================
echo  [v] SNMK installed and configured!
if "%CLI_STATUS%"=="registered" (
    echo  [v] 'snmk' and 'swa' commands registered for terminal usage.
) else (
    echo  [v] Launch with run.bat or: %PY_CMD% run.py
)
echo  Starting SNMK Dashboard...
echo  (The dashboard opens at the address run.py selects)
echo ===================================================
echo.
echo Starting server in 2 seconds...
timeout /t 2 >nul 2>&1
call run.bat
