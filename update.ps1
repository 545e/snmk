<#
.SYNOPSIS
    SNMK - one-click update and restart (Windows).

.DESCRIPTION
    Pulls the latest source, refreshes dependencies, optionally runs the test
    suite, restarts the background server and waits until it is healthy.

    A failing test or smoke check exits before the running server is touched,
    so a bad update never takes the platform down.

.PARAMETER SkipPull
    Do not run git pull (still restarts).
.PARAMETER SkipInstall
    Do not run pip install -r requirements.txt.
.PARAMETER RunTests
    Run the full pytest suite instead of the fast import smoke check.
.PARAMETER NoBrowser
    Do not open the dashboard in the browser after a successful restart.

.EXAMPLE
    .\update.ps1
.EXAMPLE
    .\update.ps1 -RunTests
#>
[CmdletBinding()]
param(
    [switch]$SkipPull,
    [switch]$SkipInstall,
    [switch]$RunTests,
    [switch]$NoBrowser
)

$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot

function Write-Step([string]$Message) { Write-Host "`n=== $Message ===" -ForegroundColor Cyan }
function Write-Ok([string]$Message) { Write-Host "[OK] $Message" -ForegroundColor Green }
function Write-Warn([string]$Message) { Write-Host "[!] $Message" -ForegroundColor Yellow }

$started = Get-Date

# Same interpreter preference as run.ps1: the project venv first.
$python = $null
if (Test-Path (Join-Path $PSScriptRoot 'venv\Scripts\python.exe')) {
    $python = Join-Path $PSScriptRoot 'venv\Scripts\python.exe'
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $python = 'python'
} else {
    throw 'Python 3 was not found. Run install.bat first.'
}

# ---------------------------------------------------------------- 1. update
if (-not $SkipPull) {
    Write-Step 'Updating source (git pull --ff-only)'
    if (-not (Test-Path (Join-Path $PSScriptRoot '.git'))) {
        Write-Warn 'Not a git checkout - skipping the update.'
    } elseif (-not (Get-Command git -ErrorAction SilentlyContinue)) {
        Write-Warn 'git is not installed - skipping the update.'
    } else {
        # Untracked artifacts (screenshots, logs) do not block a fast-forward
        # pull; only modified tracked files would be at risk.
        $dirty = git status --porcelain --untracked-files=no
        if ($dirty) {
            Write-Warn 'The working tree has local changes; git pull was skipped so nothing is overwritten.'
            $dirty | Select-Object -First 8 | ForEach-Object { Write-Host "       $_" -ForegroundColor DarkGray }
        } else {
            git fetch --prune
            if ($LASTEXITCODE -ne 0) { throw 'git fetch failed.' }
            git pull --ff-only
            if ($LASTEXITCODE -ne 0) { throw 'git pull --ff-only failed. Resolve the branch state and retry.' }
            Write-Ok 'Source updated.'
        }
    }
}

# ----------------------------------------------------------- 2. dependencies
if (-not $SkipInstall) {
    Write-Step 'Refreshing Python dependencies'
    & $python -m pip install --disable-pip-version-check --quiet -r requirements.txt
    if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed.' }
    Write-Ok 'Dependencies are up to date.'
}

# ----------------------------------------------------------------- 3. verify
if ($RunTests) {
    Write-Step 'Running the test suite (this takes a while)'
    & $python -m pytest -q tests/ --ignore=tests/e2e_map_browser_test.py
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed - the running server was left untouched.' }
    Write-Ok 'All tests passed.'
} else {
    Write-Step 'Import smoke check'
    & $python -W ignore -c 'import web.server, core.database'
    if ($LASTEXITCODE -ne 0) { throw 'Smoke check failed - the application cannot be imported; server left untouched.' }
    Write-Ok 'Smoke check passed (use -RunTests for the full suite).'
}

# ------------------------------------------------------------------- 4. stop
Write-Step 'Stopping the running server'
& (Join-Path $PSScriptRoot 'stop.ps1')
Start-Sleep -Milliseconds 800

# ------------------------------------------------------------------ 5. start
Write-Step 'Starting the server in the background'
$pythonw = Join-Path $PSScriptRoot 'venv\Scripts\pythonw.exe'
if (-not (Test-Path $pythonw)) { $pythonw = $python }
$server = Start-Process -FilePath $pythonw -ArgumentList 'start_server.pyw' `
    -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru
Write-Ok "Server process started (PID $($server.Id))."

# ------------------------------------------------------------------ 6. ready
Write-Step 'Waiting for the server to become ready'
$configuredPort = if ($env:SWA_PORT -match '^\d+$') { [int]$env:SWA_PORT } else { 8000 }
$candidatePorts = @($configuredPort, 8000, 8001) | Sort-Object -Unique
$deadline = (Get-Date).AddSeconds(120)
$url = $null
while (-not $url -and (Get-Date) -lt $deadline) {
    if ($server.HasExited) { break }
    foreach ($port in $candidatePorts) {
        foreach ($path in @('/health/ready', '/api/health')) {
            try {
                $response = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$port$path" -TimeoutSec 2
                if ($response.StatusCode -eq 200) { $url = "http://127.0.0.1:$port"; break }
            } catch { }
        }
        if ($url) { break }
    }
    if (-not $url) { Start-Sleep -Seconds 1 }
}

if (-not $url) {
    throw "The server did not become ready within 120s. See data\server-console.log for details."
}
Write-Ok "Server is ready at $url"

if (-not $NoBrowser) { Start-Process $url }

Write-Host ("`nDone in {0:n1}s." -f ((Get-Date) - $started).TotalSeconds) -ForegroundColor Green
