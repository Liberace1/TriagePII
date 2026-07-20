# TriagePII setup - creates a venv, installs deps, runs a demo scan.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

python -m venv venv
$py = ".\venv\Scripts\python.exe"

& $py -m pip install --quiet --upgrade pip
& $py -m pip install --quiet -r requirements.txt

Write-Host ""
Write-Host "TriagePII ready. Demo scan of the synthetic sample corpus:"
Write-Host ""
& $py -m triagepii scan samples/
Write-Host ""
Write-Host "Try:  python -m triagepii scan samples/ --unmask     (reveal raw values)"
Write-Host "      python -m triagepii scan samples/ --json       (machine-readable)"
