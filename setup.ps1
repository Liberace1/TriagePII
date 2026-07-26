# TriagePII setup - creates a venv, installs deps, launches the web UI.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

python -m venv venv
$py = ".\venv\Scripts\python.exe"

& $py -m pip install --quiet --upgrade pip
& $py -m pip install --quiet -r requirements.txt

Write-Host ""
Write-Host "TriagePII ready. Launching the local web UI at http://127.0.0.1:8770 ..."
Write-Host "(Ctrl+C to stop. CLI instead:  python -m triagepii scan samples/)"
Write-Host ""
& $py -m triagepii.web
