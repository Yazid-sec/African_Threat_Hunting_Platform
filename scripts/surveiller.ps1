Set-Location (Split-Path -Parent $PSScriptRoot)
$env:PYTHONIOENCODING = "utf-8"
New-Item -ItemType Directory -Force diagnostics | Out-Null
git pull --ff-only origin main *>> diagnostics\pipeline.log
& .\.venv\Scripts\python.exe pipeline.py --max 10 *>> diagnostics\pipeline.log
