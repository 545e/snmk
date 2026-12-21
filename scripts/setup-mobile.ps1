$ErrorActionPreference = "Stop"
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    if (!(Test-Path 'venv\Scripts\python.exe')) {
        if (Get-Command py -ErrorAction SilentlyContinue) { py -3 -m venv venv }
        else { python -m venv venv }
        if ($LASTEXITCODE) { throw 'Python environment creation failed' }
    }
    $python = (Resolve-Path 'venv\Scripts\python.exe').Path
    & $python -m pip install -r requirements.txt
    if ($LASTEXITCODE) { throw 'Dependency installation failed' }
    & $python -m pip check
    if ($LASTEXITCODE) { throw 'Incompatible dependencies' }
    & $python -c "import web.map_workspace, phonenumbers, email_validator"
    if ($LASTEXITCODE) { throw 'MAP import check failed' }
    Write-Host 'MAP dependencies ready. Run .\run.ps1 from the checkout.'
} finally { Pop-Location }
