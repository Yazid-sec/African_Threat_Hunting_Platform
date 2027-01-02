Set-Location (Split-Path -Parent $PSScriptRoot)
$env:PYTHONIOENCODING = "utf-8"
New-Item -ItemType Directory -Force diagnostics | Out-Null

# 1. Collecte et push GitHub
& .\scripts\collecte_et_push.ps1

# 2. Reception, verification, score et IA
& .\.venv\Scripts\python.exe pipeline.py --max 10 *>> diagnostics\pipeline.log
