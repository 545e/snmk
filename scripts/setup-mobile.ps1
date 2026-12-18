# SNMK MAP - Mobile Number & Geolocation setup (Windows PowerShell)
# Reuses an existing virtual environment and never overwrites .env.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host "[1/5] Checking Python..."
$python = "python"
if (Get-Command py -ErrorAction SilentlyContinue) { $python = "py -3" }
$version = & $python --version
Write-Host "      $version"
if ($version -notmatch "3\.(1[0-9])") { throw "Python 3.10+ is required." }

Write-Host "[2/5] Locating an existing virtual environment..."
$venv = $null
foreach ($candidate in @("venv", ".venv")) {
    if (Test-Path "$candidate\Scripts\python.exe") { $venv = $candidate; break }
}
if (-not $venv) {
    Write-Host "      Creating .venv"
    & $python -m venv .venv
    $venv = ".venv"
}
$pythonExe = "$venv\Scripts\python.exe"
Write-Host "      Using $pythonExe"

Write-Host "[3/5] Installing requirements (no unrelated upgrades)..."
& $pythonExe -m pip install --upgrade pip | Out-Null
& $pythonExe -m pip install -r requirements.txt

Write-Host "[4/5] Preserving environment configuration..."
if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "      Created .env from .env.example (fill in only what you need)."
} else {
    Write-Host "      Existing .env left untouched."
}
if (-not (Select-String -Path ".env" -Pattern "CONTACT_LOOKUP_HMAC_KEY=..*" -Quiet)) {
    Write-Host "      Optional: set CONTACT_LOOKUP_HMAC_KEY and MOBILE_DIRECTORY_ENABLED=true to use the authorized directory."
}

Write-Host "[5/5] Verifying module availability..."
& $pythonExe -c "import phonenumbers, httpx, fastapi, pydantic; from core.map_mobile_store import map_mobile_store; from web.map_mobile_api import router; print('      Mobile Number module OK')"

Write-Host ""
Write-Host "Start SNMK with:"
Write-Host "  $pythonExe run.py"
Write-Host "Then open http://127.0.0.1:8000/#/map (Mobile Number is the first tab)."
