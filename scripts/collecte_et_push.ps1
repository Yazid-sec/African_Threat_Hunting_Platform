param([switch]$SkipCollection)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$logDir = Join-Path $root "diagnostics"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$logPath = Join-Path $logDir ("publication_github_" + (Get-Date -Format "yyyyMMdd") + ".log")

function Log($message) {
    $ligne = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') - $message"
    Add-Content -Path $logPath -Value $ligne -Encoding UTF8
    Write-Host $ligne
}

try {
    $branche = (& git branch --show-current).Trim()
    if ($LASTEXITCODE -ne 0 -or $branche -ne "main") {
        throw "Le dépôt n'est pas sur la branche main."
    }

    & git diff --cached --quiet
    if ($LASTEXITCODE -eq 1) {
        throw "Des changements sont déjà staged. Publication interrompue par sécurité."
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Impossible de vérifier les changements Git."
    }

    if (-not $SkipCollection) {
        Log "Démarrage de la collecte CTI."
        $python = Join-Path $root ".venv\Scripts\python.exe"
        & $python (Join-Path $root "collectors\collect_etendu.py")
        if ($LASTEXITCODE -ne 0) {
            throw "La collecte a échoué. Aucun push effectué."
        }
    }

    # Fichiers autorisés uniquement
    & git add -- .gitignore profiles/industrial.yaml docs/journal-collecte.md scripts/collecte_et_push.ps1
    if ($LASTEXITCODE -ne 0) { throw "Échec de préparation des fichiers du projet." }

    & git add --ignore-removal -- ':(glob)exports/collecte_etendue_*.json' ':(glob)reports/bilan_collecte_*.json' ':(glob)captures/collecte/*.json'
    if ($LASTEXITCODE -ne 0) { throw "Échec de préparation des données de collecte." }

    $staged = @(& git diff --cached --name-only)
    if ($LASTEXITCODE -ne 0) { throw "Impossible de lire les fichiers préparés." }

    $interdits = @($staged | Where-Object {
        $_ -notmatch '^(?:\.gitignore|profiles/industrial\.yaml|docs/journal-collecte\.md|scripts/collecte_et_push\.ps1|exports/collecte_etendue_[^/]+\.json|reports/bilan_collecte_[^/]+\.json|captures/collecte/[^/]+\.json)$'
    })
    if ($interdits.Count -gt 0) {
        throw "Fichiers hors périmètre détectés : $($interdits -join ', ')"
    }

    if ($staged.Count -eq 0) {
        Log "Aucune nouvelle donnée à publier."
        exit 0
    }

    Log "Fichiers préparés : $($staged.Count)"
    & git commit -m "data: collecte CTI automatique $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
    if ($LASTEXITCODE -ne 0) { throw "Échec du commit Git." }

    $env:GIT_TERMINAL_PROMPT = "0"
    & git push origin main
    if ($LASTEXITCODE -ne 0) {
        throw "Push refusé ou authentification indisponible. Le commit local est conservé."
    }

    Log "Publication GitHub réussie."
}
catch {
    Log "ÉCHEC : $($_.Exception.Message)"
    exit 1
}
