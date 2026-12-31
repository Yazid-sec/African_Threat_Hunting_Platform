[CmdletBinding()]
param(
    [switch]$InstallerTache,
    [switch]$Etat,
    [switch]$Verifier,
    [switch]$SkipCollection,
    [ValidatePattern('^(?:[01]\d|2[0-3]):[0-5]\d$')]
    [string]$Heure = '07:00',
    [ValidateRange(1, 240)]
    [int]$Minutes = 30,
    [ValidateRange(1, 20000)]
    [int]$Requetes = 600,
    [string]$BranchePublication = '',
    [string]$GitExe = ''
)

$ErrorActionPreference = 'Stop'
$Racine = Split-Path -Parent $PSScriptRoot
$CheminScript = $PSCommandPath
$NomTache = 'PIC-Collecte-CTI-Quotidienne'
$DossierLogs = Join-Path $Racine 'diagnostics'
$CheminLog = Join-Path $DossierLogs ('publication_github_' + (Get-Date -Format 'yyyyMMdd') + '.log')
$Python = Join-Path $Racine '.venv/Scripts/python.exe'
$Collecteur = Join-Path $Racine 'collectors/collect_etendu.py'
Set-Location -LiteralPath $Racine

function Ecrire-Log([string]$Message) {
    New-Item -ItemType Directory -Force -Path $DossierLogs | Out-Null
    $messagePropre = $Message -replace '(?i)(https?://)[^/\s]+@', '$1[identifiants-masques]@'
    $ligne = '{0} - {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $messagePropre
    Add-Content -LiteralPath $CheminLog -Value $ligne -Encoding UTF8
    Write-Host $ligne
}

function Argument-Natif([string]$Valeur) {
    $echappe = [regex]::Replace($Valeur, '(\\*)"', '$1$1\"')
    return '"' + [regex]::Replace($echappe, '(\\+)$', '$1$1') + '"'
}

function Executer-Programme {
    param([string]$Executable, [string[]]$Arguments, [int]$Secondes = 120, [switch]$Git)
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $Executable
    $info.Arguments = (($Arguments | ForEach-Object { Argument-Natif $_ }) -join ' ')
    $info.WorkingDirectory = $Racine
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = [Text.Encoding]::UTF8
    $info.StandardErrorEncoding = [Text.Encoding]::UTF8
    $info.EnvironmentVariables['PYTHONIOENCODING'] = 'utf-8'
    if ($Git) {
        $info.EnvironmentVariables['GIT_TERMINAL_PROMPT'] = '0'
        $info.EnvironmentVariables['GCM_INTERACTIVE'] = 'Never'
    }
    $processus = New-Object System.Diagnostics.Process
    $processus.StartInfo = $info
    try {
        [void]$processus.Start()
        $sortie = $processus.StandardOutput.ReadToEndAsync()
        $erreur = $processus.StandardError.ReadToEndAsync()
        if (-not $processus.WaitForExit($Secondes * 1000)) {
            if ($env:OS -eq 'Windows_NT') {
                & "$env:SystemRoot\System32\taskkill.exe" /PID $processus.Id /T /F 2>&1 | Out-Null
            }
            else { $processus.Kill($true) }
            [void]$processus.WaitForExit(5000)
            if ($sortie.IsCompleted) { Ecrire-Log $sortie.Result.TrimEnd() }
            if ($erreur.IsCompleted) { Ecrire-Log $erreur.Result.TrimEnd() }
            throw "Delai depasse pour $([IO.Path]::GetFileName($Executable))."
        }
        return [pscustomobject]@{ Code = $processus.ExitCode; Sortie = $sortie.Result; Erreur = $erreur.Result }
    }
    finally { $processus.Dispose() }
}

function Trouver-Git {
    if ([string]::IsNullOrWhiteSpace($script:GitExe)) {
        $commande = Get-Command git -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($commande) { $script:GitExe = $commande.Source }
    }
    if (-not $script:GitExe -or -not (Test-Path -LiteralPath $script:GitExe -PathType Leaf)) {
        throw 'Git introuvable. La collecte peut fonctionner, mais pas la publication.'
    }
    $script:GitExe = (Resolve-Path -LiteralPath $script:GitExe).Path
}

function Executer-Git([string[]]$Arguments) {
    Trouver-Git
    Executer-Programme -Executable $GitExe -Arguments (@('-c', 'core.quotepath=false', '-c', 'credential.interactive=false') + $Arguments) -Git
}

function Lire-Git([string[]]$Arguments) {
    $resultat = Executer-Git -Arguments $Arguments
    if ($resultat.Code -ne 0) {
        throw "Git a refuse '$($Arguments[0])' : $($resultat.Erreur.Trim()) $($resultat.Sortie.Trim())"
    }
    return $resultat.Sortie.TrimEnd("`r", "`n")
}

function Chemins-Git([string[]]$Arguments) {
    $texte = Lire-Git -Arguments $Arguments
    @($texte -split "`0" | Where-Object { $_ -ne '' })
}

function Est-Publiable([string]$Chemin) {
    return $Chemin -match '^(?:docs/journal-collecte\.md|exports/collecte_(?:etendue|historique)_[^/\\]+\.json|reports/bilan_collecte_[^/\\]+\.json|captures/collecte/[^/\\]+\.json)$'
}

function Est-EtatLocal([string]$Chemin) {
    return $Chemin -in @('reports/collecte_historique_checkpoint.json', '.collecte_cti.lock')
}

function Lire-ContenuProjet([string]$Chemin, [string]$Revision = '') {
    if ($Revision) {
        return Lire-Git @('show', ('{0}:{1}' -f $Revision, $Chemin))
    }
    $absolu = if ([IO.Path]::IsPathRooted($Chemin)) { $Chemin } else { Join-Path $Racine $Chemin }
    return [IO.File]::ReadAllText($absolu, [Text.Encoding]::UTF8)
}

function Lire-Json([string]$Chemin, [string]$Revision = '') {
    ConvertFrom-Json -InputObject (Lire-ContenuProjet $Chemin $Revision)
}

function Lire-Fiches([string]$Chemin, [string]$Revision = '') {
    $texte = Lire-ContenuProjet $Chemin $Revision
    # Une propriete JSON conserve les tableaux de la meme facon en PowerShell 5.1 et 7.
    if ($texte.TrimStart().StartsWith('[')) { $texte = '{"renseignements":' + $texte + '}' }
    $objet = ConvertFrom-Json -InputObject $texte
    if ($objet -isnot [pscustomobject] -or $objet.renseignements -isnot [array]) {
        throw "Format d'export inconnu : $Chemin"
    }
    foreach ($fiche in $objet.renseignements) {
        if ($fiche -isnot [pscustomobject]) { throw "Fiche JSON invalide dans $Chemin" }
        $fiche
    }
}

function Verifier-Preuve($Fiche, [string]$Revision = '') {
    if ($Fiche.tlp -cne 'TLP:CLEAR') {
        throw "La fiche $($Fiche.id) n'est pas TLP:CLEAR. Elle reste locale."
    }
    if (-not $Fiche.id -or $Fiche.empreinte_sha256 -notmatch '^[a-fA-F0-9]{64}$' -or
        $Fiche.capture -isnot [string] -or $Fiche.capture -notmatch '^captures/collecte/[^/\\]+\.json$') {
        throw 'Fiche ou chemin de preuve incomplet.'
    }
    $preuve = Lire-Json $Fiche.capture $Revision
    if ($preuve.id -cne $Fiche.id -or $preuve.empreinte_sha256 -cne $Fiche.empreinte_sha256) {
        throw "Preuve incoherente pour $($Fiche.id). Les donnees restent locales."
    }
    if ($preuve.PSObject.Properties['tlp'] -and $preuve.tlp -cne 'TLP:CLEAR') {
        throw "La preuve $($Fiche.capture) n'est pas TLP:CLEAR. Elle reste locale."
    }
}

function Verifier-Export([string]$Chemin, [string]$Revision = '') {
    $fiches = @(Lire-Fiches $Chemin $Revision)
    foreach ($fiche in $fiches) { Verifier-Preuve $fiche $Revision }
    return $fiches.Count
}

function Verifier-Fichiers([string[]]$Chemins, [string]$Revision = '') {
    $captures = @($Chemins | Where-Object { $_ -like 'captures/collecte/*' })
    $liens = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($chemin in $Chemins) {
        if ($chemin -like 'exports/*') { [void](Verifier-Export $chemin $Revision) }
        elseif ($chemin -like '*.json') { [void](Lire-Json $chemin $Revision) }
    }
    if ($captures.Count -eq 0) { return }
    if ($Revision) {
        $exports = @(Chemins-Git @('ls-tree', '-r', '--name-only', '-z', $Revision, '--', 'exports/'))
    }
    else {
        $exports = @(Chemins-Git @('ls-files', '-z', '--', 'exports/')) + @($Chemins | Where-Object { $_ -like 'exports/*' })
    }
    $exports = @($exports | Where-Object { Est-Publiable $_ } | Sort-Object -Unique)
    foreach ($export in $exports) {
        foreach ($fiche in @(Lire-Fiches $export $Revision)) {
            if ($fiche.capture -notin $captures) { continue }
            Verifier-Preuve $fiche $Revision
            if ($liens.ContainsKey($fiche.capture)) {
                $precedente = $liens[$fiche.capture]
                if ($precedente.id -cne $fiche.id -or $precedente.empreinte_sha256 -cne $fiche.empreinte_sha256) {
                    throw "Deux fiches incompatibles utilisent la preuve $($fiche.capture)."
                }
            }
            $liens[$fiche.capture] = $fiche
        }
    }
    foreach ($capture in $captures) {
        if (-not $liens.ContainsKey($capture)) {
            throw "Preuve sans fiche TLP:CLEAR associee : $capture. Elle reste locale."
        }
    }
}

function Lancer-Collecte {
    foreach ($chemin in @($Python, $Collecteur)) {
        if (-not (Test-Path -LiteralPath $chemin -PathType Leaf)) { throw "Fichier absent : $chemin" }
    }
    $anciensBilans = @(Get-ChildItem -Path (Join-Path $Racine 'reports') -Filter 'bilan_collecte_*.json' -File -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    Ecrire-Log "Collecte en cours : $Minutes minutes au maximum, $Requetes requetes."
    $resultat = Executer-Programme -Executable $Python -Arguments @('-B', '-u', $Collecteur, '--minutes', "$Minutes", '--requetes', "$Requetes") -Secondes ($Minutes * 60 + 90)
    if ($resultat.Sortie.Trim()) { Ecrire-Log $resultat.Sortie.TrimEnd() }
    if ($resultat.Erreur.Trim()) { Ecrire-Log $resultat.Erreur.TrimEnd() }
    if ($resultat.Code -ne 0) { throw "Collecte terminee avec le code $($resultat.Code). Aucune publication automatique." }
    $nouveauxBilans = @(Get-ChildItem -Path (Join-Path $Racine 'reports') -Filter 'bilan_collecte_*.json' -File -ErrorAction Stop | Where-Object { $_.Name -notin $anciensBilans })
    if ($nouveauxBilans.Count -ne 1) {
        throw 'Aucun bilan unique de fin de collecte. Les donnees sont conservees ; aucun envoi automatique.'
    }
    $bilan = Lire-Json $nouveauxBilans[0].FullName
    if (-not $bilan.date_execution -or -not $bilan.raison_arret -or $bilan.raison_arret -eq 'echec_execution') {
        throw 'Le bilan ne confirme pas une fin normale. Aucun envoi automatique.'
    }
    $total = 0
    if (-not [int]::TryParse([string]$bilan.elements_uniques_collectes, [ref]$total) -or $total -lt 0) {
        throw 'Le bilan ne contient pas un nombre de fiches valide.'
    }
    if ($bilan.export_fiches) {
        if ($bilan.export_fiches -notmatch '^collecte_etendue_[^/\\]+\.json$') { throw "Nom d'export inattendu dans le bilan." }
        $compte = Verifier-Export (Join-Path $Racine ('exports/' + $bilan.export_fiches))
        if ($compte -ne $total) { throw "Le bilan et l'export ne contiennent pas le meme nombre de fiches." }
    }
    elseif ($total -ne 0) { throw "Le bilan annonce des fiches sans nom d'export." }
    Ecrire-Log "Collecte terminee : $total nouvelle(s) fiche(s), bilan $($nouveauxBilans[0].Name)."
}

function Verifier-CommitsSortants([string]$Base, [string]$Sommet) {
    $intervalle = "$Base..$Sommet"
    if ((Lire-Git @('rev-list', '--min-parents=2', $intervalle))) {
        throw 'Une fusion attend un envoi. Publier cette fusion manuellement avant la reprise automatique.'
    }
    $commits = @((Lire-Git @('rev-list', $intervalle)) -split '\r?\n' | Where-Object { $_ })
    foreach ($commit in $commits) {
        $chemins = @(Chemins-Git @('diff-tree', '--root', '--no-commit-id', '--name-only', '-r', '-z', $commit))
        $interdits = @($chemins | Where-Object { -not (Est-Publiable $_) })
        $supprimes = @(Chemins-Git @('diff-tree', '--root', '--no-commit-id', '--name-only', '--diff-filter=D', '-r', '-z', $commit))
        if ($interdits.Count -gt 0 -or $supprimes.Count -gt 0) {
            throw 'Un commit local contient du code, des reglages ou des suppressions. Publier ce commit manuellement.'
        }
        Verifier-Fichiers $chemins $commit
    }
}

function Verifier-Branche([string]$Sommet) {
    $branche = Lire-Git @('symbolic-ref', '--quiet', '--short', 'HEAD')
    $headActuel = Lire-Git @('rev-parse', 'HEAD')
    if ($branche -ne $BranchePublication -or $headActuel -ne $Sommet) {
        throw 'La branche ou le commit a change pendant la publication. Envoi interrompu.'
    }
}

function Publier-Donnees {
    if ([string]::IsNullOrWhiteSpace($BranchePublication)) {
        Ecrire-Log 'Collecte seule : aucune branche de publication configuree.'
        return 0
    }
    try {
        $branche = Lire-Git @('symbolic-ref', '--quiet', '--short', 'HEAD')
        if ($branche -ne $BranchePublication) {
            Ecrire-Log "Publication differee : branche actuelle $branche ; branche prevue $BranchePublication."
            return 0
        }
        $index = Executer-Git @('diff', '--cached', '--quiet')
        if ($index.Code -eq 1) {
            Ecrire-Log "Publication differee : des fichiers sont deja prepares dans Git. L'index est conserve."
            return 0
        }
        if ($index.Code -ne 0) { throw "Impossible de lire l'index Git." }
        $suivis = @(Chemins-Git @('diff', '--name-only', '-z', 'HEAD', '--'))
        $nouveaux = @(Chemins-Git @('ls-files', '--others', '--exclude-standard', '-z'))
        $horsPerimetre = @(($suivis + $nouveaux) | Where-Object { -not (Est-Publiable $_) -and -not (Est-EtatLocal $_) })
        if ($horsPerimetre.Count -gt 0) {
            Ecrire-Log "Publication differee : enregistrer et publier d'abord les changements du projet ($($horsPerimetre -join ', '))."
            return 0
        }
        $supprimes = @(Chemins-Git @('diff', '--name-only', '--diff-filter=D', '-z', 'HEAD', '--') | Where-Object { Est-Publiable $_ })
        if ($supprimes.Count -gt 0) { throw 'Des donnees ont ete supprimees localement. Leur publication doit etre manuelle.' }
        $candidats = @(($suivis + $nouveaux) | Where-Object { Est-Publiable $_ } | Sort-Object -Unique)
        Verifier-Fichiers $candidats
        $sommet = Lire-Git @('rev-parse', 'HEAD')
        [void](Lire-Git @('fetch', '--no-tags', 'origin', "refs/heads/$BranchePublication"))
        $distant = Lire-Git @('rev-parse', 'FETCH_HEAD')
        $ascendance = Executer-Git @('merge-base', '--is-ancestor', $distant, $sommet)
        if ($ascendance.Code -eq 1) { throw 'La branche distante a avance ou diverge. Aucune fusion automatique ; les donnees restent locales.' }
        if ($ascendance.Code -ne 0) { throw 'Impossible de comparer les historiques Git.' }
        Verifier-CommitsSortants $distant $sommet
        Verifier-Branche $sommet
        if ($candidats.Count -gt 0) {
            $index = Executer-Git @('diff', '--cached', '--quiet')
            if ($index.Code -ne 0) { throw "L'index Git a change pendant les controles. Preparation interrompue." }
            [void](Lire-Git (@('add', '--') + $candidats))
            Verifier-Branche $sommet
            $message = 'data: collecte CTI automatique ' + (Get-Date -Format 'yyyy-MM-dd HH:mm')
            [void](Lire-Git (@('commit', '--only', '-m', $message, '--') + $candidats))
            $sommet = Lire-Git @('rev-parse', 'HEAD')
            Ecrire-Log "$($candidats.Count) fichier(s) de collecte enregistres dans un commit local."
        }
        Verifier-CommitsSortants $distant $sommet
        Verifier-Branche $sommet
        if ($sommet -eq $distant) {
            Ecrire-Log 'Aucune donnee ni aucun commit en attente de publication.'
            return 0
        }
        [void](Lire-Git @('push', 'origin', ('{0}:refs/heads/{1}' -f $sommet, $BranchePublication)))
        Ecrire-Log "Publication GitHub reussie sur $BranchePublication."
        return 0
    }
    catch {
        Ecrire-Log "Publication non effectuee : $($_.Exception.Message) Les fichiers et les commits locaux sont conserves."
        return 2
    }
}

function Verifier-Installation {
    foreach ($chemin in @($Python, $Collecteur)) {
        if (-not (Test-Path -LiteralPath $chemin -PathType Leaf)) { throw "Fichier absent : $chemin" }
    }
    $test = Executer-Programme -Executable $Python -Arguments @('-B', $Collecteur, '--self-test')
    if ($test.Sortie.Trim()) { Write-Host $test.Sortie.TrimEnd() }
    if ($test.Code -ne 0) { throw "Test local du collecteur en echec : $($test.Erreur.Trim())" }
    Trouver-Git
    $branche = Lire-Git @('symbolic-ref', '--quiet', '--short', 'HEAD')
    Write-Host "Branche actuelle : $branche"
    Write-Host "Git : $GitExe"
    Write-Host 'Verification locale terminee. Aucune collecte reseau ni publication lancee.'
}

function Afficher-Tache {
    if ($env:OS -ne 'Windows_NT') { throw 'Le planificateur concerne Windows.' }
    $tache = Get-ScheduledTask -TaskPath '\' | Where-Object { $_.TaskName -eq $NomTache } | Select-Object -First 1
    if (-not $tache) { Write-Host "Tache absente : $NomTache"; return }
    $info = Get-ScheduledTaskInfo -TaskName $NomTache -TaskPath '\'
    [pscustomobject]@{
        Tache = $tache.TaskName
        Etat = $tache.State
        Compte = $tache.Principal.UserId
        Connexion = $tache.Principal.LogonType
        Droits = $tache.Principal.RunLevel
        DerniereExecution = $info.LastRunTime
        DernierResultat = ('{0} (0x{0:X8})' -f [uint32]$info.LastTaskResult)
        ProchaineExecution = $info.NextRunTime
        Rattrapage = $tache.Settings.StartWhenAvailable
        Reveil = $tache.Settings.WakeToRun
        AutoriseeSurBatterie = (-not $tache.Settings.DisallowStartIfOnBatteries)
        ArretSurBatterie = $tache.Settings.StopIfGoingOnBatteries
        ReseauRequis = $tache.Settings.RunOnlyIfNetworkAvailable
        Instances = $tache.Settings.MultipleInstances
        DureeMaximale = $tache.Settings.ExecutionTimeLimit
    } | Format-List | Out-Host
    $tache.Actions | Select-Object Execute, Arguments, WorkingDirectory | Format-List | Out-Host
}

function Resoudre-SidCompte {
    param([string]$Nom, [string]$CompteCourant, [string]$SidCourant)
    $nomCompte = $Nom.Trim()
    if (-not $nomCompte) { throw 'Le compte Windows a identifier est vide.' }
    if ($nomCompte -eq $SidCourant) { return $SidCourant }
    $estSid = $nomCompte -match '^S-\d-'
    if (-not $estSid) {
        if ($nomCompte.StartsWith('.\', [StringComparison]::Ordinal)) {
            $nomCompte = [Environment]::MachineName + '\' + $nomCompte.Substring(2)
        }
        elseif (-not $nomCompte.Contains('\') -and -not $nomCompte.Contains('@')) {
            $nomCompte = [Environment]::MachineName + '\' + $nomCompte
        }
        if ([string]::Equals($nomCompte, $CompteCourant, [StringComparison]::OrdinalIgnoreCase)) {
            return $SidCourant
        }
    }
    try {
        if ($estSid) { return ([Security.Principal.SecurityIdentifier]::new($nomCompte)).Value }
        return ([Security.Principal.NTAccount]::new($nomCompte)).Translate([Security.Principal.SecurityIdentifier]).Value
    }
    catch {
        $cause = $_.Exception.GetBaseException().Message
        throw "Impossible d'identifier '$Nom' sous la forme '$nomCompte'. Session actuelle : '$CompteCourant'. Cause Windows : $cause"
    }
}

function Compte-DefinitionTache([string]$Definition) {
    $document = New-Object System.Xml.XmlDocument
    $document.XmlResolver = $null
    $document.LoadXml($Definition)
    $comptes = $document.SelectNodes("/*[local-name()='Task']/*[local-name()='Principals']/*[local-name()='Principal']/*[local-name()='UserId']")
    if ($comptes.Count -ne 1 -or [string]::IsNullOrWhiteSpace($comptes[0].InnerText)) {
        throw "La definition de la tache ne contient pas un compte utilisateur unique."
    }
    return $comptes[0].InnerText.Trim()
}

function Installer-Tache {
    if ($env:OS -ne 'Windows_NT') { throw 'Installation reservee a Windows.' }
    Verifier-Installation
    if ($BranchePublication) {
        $controle = Executer-Git @('check-ref-format', '--branch', $BranchePublication)
        if ($BranchePublication -match '["\r\n]' -or $controle.Code -ne 0 -or $controle.Sortie.Trim() -ne $BranchePublication) {
            throw 'Nom de branche de publication invalide.'
        }
    }
    $identite = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $identite.User -or [string]::IsNullOrWhiteSpace($identite.Name)) {
        throw 'Windows ne fournit pas une identite utilisateur exploitable.'
    }
    $compte = $identite.Name
    $sid = $identite.User
    Ecrire-Log "Compte Windows actuel : $compte"
    $existante = Get-ScheduledTask -TaskPath '\' | Where-Object { $_.TaskName -eq $NomTache } | Select-Object -First 1
    if ($existante -and [string]$existante.State -eq 'Running') { throw 'La tache tourne deja. Attendre sa fin avant de modifier sa definition.' }
    $definitionExistante = ''
    if ($existante) {
        $definitionExistante = Export-ScheduledTask -TaskName $NomTache -TaskPath '\'
        $utilisateur = Compte-DefinitionTache $definitionExistante
        $sidTache = Resoudre-SidCompte -Nom $utilisateur -CompteCourant $compte -SidCourant $sid.Value
        if ($sidTache -ne $sid.Value) {
            throw "La tache utilise le compte '$utilisateur', different de la session '$compte'. Relancer sous le compte de la tache."
        }
    }
    $sauvegarde = ''
    if ($existante) {
        $dossier = Join-Path ([IO.Path]::GetTempPath()) ('PIC_tache_' + (Get-Date -Format 'yyyyMMdd_HHmmss_fffffff'))
        New-Item -ItemType Directory -Path $dossier | Out-Null
        $sauvegarde = Join-Path $dossier 'tache_avant.xml'
        [IO.File]::WriteAllText($sauvegarde, $definitionExistante, [Text.Encoding]::Unicode)
        Ecrire-Log "Definition precedente sauvegardee : $sauvegarde"
    }
    $executable = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
    $argumentsTache = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Minutes {1} -Requetes {2} -GitExe "{3}"' -f $CheminScript, $Minutes, $Requetes, $GitExe
    if ($BranchePublication) { $argumentsTache += ' -BranchePublication "{0}"' -f $BranchePublication }
    $action = New-ScheduledTaskAction -Execute $executable -Argument $argumentsTache -WorkingDirectory $Racine
    $premiereExecution = [datetime]::Today.Add([timespan]::ParseExact($Heure, 'hh\:mm', [Globalization.CultureInfo]::InvariantCulture))
    if ($premiereExecution -le (Get-Date)) { $premiereExecution = $premiereExecution.AddDays(1) }
    $declencheur = New-ScheduledTaskTrigger -Daily -At $premiereExecution
    $reglages = New-ScheduledTaskSettingsSet -Compatibility Win8 -MultipleInstances IgnoreNew -StartWhenAvailable -WakeToRun -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RunOnlyIfNetworkAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes ($Minutes + 15))
    $principal = New-ScheduledTaskPrincipal -UserId $compte -LogonType Interactive -RunLevel Limited
    $definition = New-ScheduledTask -Action $action -Trigger $declencheur -Settings $reglages -Principal $principal -Description 'Collecte CTI quotidienne en session ouverte et publication des donnees TLP:CLEAR sur la branche configuree.'
    try {
        Register-ScheduledTask -TaskName $NomTache -TaskPath '\' -InputObject $definition -Force | Out-Null
    }
    catch {
        $code = '0x{0:X8}' -f $_.Exception.HResult
        throw "Windows a refuse l'enregistrement ($code) : $($_.Exception.Message). Definition precedente sauvegardee : $sauvegarde"
    }
    Ecrire-Log "Tache enregistree pour $compte a $Heure, selon l'horloge Windows, session ouverte. Aucun mot de passe enregistre."
    Ecrire-Log 'Le reveil est demande a Windows, selon les capacites du PC. Un PC completement eteint ne peut pas executer la collecte.'
    Afficher-Tache
}

$verrou = $null
$codeSortie = 1
try {
    if ((@($InstallerTache, $Etat, $Verifier) | Where-Object { $_ }).Count -gt 1) {
        throw 'Choisir une seule option parmi InstallerTache, Etat et Verifier.'
    }
    if ($Etat) { Afficher-Tache; exit 0 }
    if ($Verifier) { Verifier-Installation; exit 0 }
    if ($InstallerTache) { Installer-Tache; exit 0 }
    New-Item -ItemType Directory -Force -Path $DossierLogs | Out-Null
    try {
        $cheminVerrou = Join-Path $DossierLogs 'collecte_et_push.lock.tmp'
        $verrou = [IO.File]::Open($cheminVerrou, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    }
    catch { throw "Une collecte/publication est deja en cours, ou son verrou est inaccessible. $($_.Exception.Message)" }
    if (-not $SkipCollection) { Lancer-Collecte }
    else { Ecrire-Log 'Publication des donnees existantes : aucune nouvelle collecte demandee.' }
    $codeSortie = Publier-Donnees
}
catch { Ecrire-Log "ECHEC : $($_.Exception.Message)" }
finally { if ($verrou) { $verrou.Dispose() } }
exit $codeSortie
