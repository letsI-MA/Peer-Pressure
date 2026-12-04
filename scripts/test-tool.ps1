<#
.SYNOPSIS
    Fuehrt die Pester-Tests des Mess-Tools aus (lokal und in GitHub Actions).

.DESCRIPTION
    Die Tests nutzen die klassische Pester-Syntax ("Should Be"), die bis Pester 4 funktioniert.
    Windows bringt Pester 3.4 mit. Fehlt eine passende Version, wird mit -Install Pester 4.10.1
    fuer den aktuellen Benutzer nachinstalliert (nur in CI gedacht).
    Mit -Analyze laeuft zusaetzlich PSScriptAnalyzer: Fehler brechen ab, Warnungen werden nur angezeigt.
#>
param(
    [switch]$Install,
    [switch]$Analyze
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

$pester = Get-Module -ListAvailable Pester | Where-Object { $_.Version.Major -lt 5 } | Sort-Object Version -Descending | Select-Object -First 1
if (-not $pester -and $Install) {
    Install-Module Pester -RequiredVersion 4.10.1 -Force -SkipPublisherCheck -Scope CurrentUser
    $pester = Get-Module -ListAvailable Pester | Where-Object { $_.Version.Major -lt 5 } | Sort-Object Version -Descending | Select-Object -First 1
}
if (-not $pester) { throw 'Pester 3 oder 4 nicht gefunden (Pester 5 versteht die Test-Syntax nicht).' }
Import-Module $pester.Path -Force
Write-Host "PowerShell $($PSVersionTable.PSVersion), Pester $($pester.Version)"

$result = Invoke-Pester (Join-Path $root 'tool\tests') -PassThru
if ($result.FailedCount -gt 0 -or $result.TotalCount -eq 0) {
    throw "Pester: $($result.FailedCount) von $($result.TotalCount) Tests fehlgeschlagen."
}

if ($Analyze) {
    if (-not (Get-Module -ListAvailable PSScriptAnalyzer)) {
        if (-not $Install) { throw 'PSScriptAnalyzer nicht installiert (mit -Install nachinstallieren).' }
        Install-Module PSScriptAnalyzer -Force -Scope CurrentUser
    }
    Import-Module PSScriptAnalyzer
    $files = @((Join-Path $root 'tool\PeerPressure.ps1'), (Join-Path $root 'scripts\package-tool.ps1'), (Join-Path $root 'scripts\test-tool.ps1'))
    $findings = @($files | ForEach-Object { Invoke-ScriptAnalyzer -Path $_ -Severity Error, Warning })
    $findings | Sort-Object ScriptName, Line | Format-Table -AutoSize ScriptName, Line, Severity, RuleName, Message | Out-String -Width 220 | Write-Host
    $errors = @($findings | Where-Object Severity -eq 'Error')
    Write-Host "PSScriptAnalyzer: $($errors.Count) Fehler, $($findings.Count - $errors.Count) Warnungen"
    if ($errors.Count) { throw 'PSScriptAnalyzer meldet Fehler.' }
}
