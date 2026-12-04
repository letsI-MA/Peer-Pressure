<#
.SYNOPSIS
    Baut das Download-Paket des Mess-Tools: dist-release\PeerPressure.zip

.DESCRIPTION
    Inhalt (Ordner "PeerPressure" im ZIP):
      PeerPressure.ps1, PeerPressure-starten.cmd, README.md, LICENSE,
      project.config.json und eine Kopie von data\ (networks.json, games.json, LICENSE).
    Relative Links in der README (../docs, ../data) werden auf GitHub-Adressen umgeschrieben,
    weil diese Ordner im Paket fehlen bzw. anders liegen.

    Mit -Version (z. B. aus dem Git-Tag "v0.1.0") wird geprueft, dass die Version im Skript
    dazu passt. So kann kein Release mit falscher Versionsnummer entstehen.

.EXAMPLE
    powershell -NoProfile -File scripts\package-tool.ps1 -Version v0.1.0
#>
param(
    [string]$Version,
    [string]$OutDir
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $root 'dist-release' }
$tool = Join-Path $root 'tool'
$script = Join-Path $tool 'PeerPressure.ps1'
$config = Get-Content -Raw -Encoding UTF8 (Join-Path $root 'project.config.json') | ConvertFrom-Json

# Version aus dem Skript lesen und ggf. mit dem Tag vergleichen.
$m = Select-String -Path $script -Pattern "^\`$script:ToolVersion = '([^']+)'" | Select-Object -First 1
if (-not $m) { throw 'ToolVersion nicht in PeerPressure.ps1 gefunden.' }
$toolVersion = $m.Matches[0].Groups[1].Value
if ($Version) {
    $want = $Version.TrimStart('v')
    if ($want -ne $toolVersion) { throw "Tag $Version passt nicht zur Tool-Version $toolVersion in PeerPressure.ps1." }
}

# Arbeitsordner aufbauen
$stage = Join-Path $OutDir 'stage'
$pkg = Join-Path $stage 'PeerPressure'
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force (Join-Path $pkg 'data') | Out-Null

Copy-Item $script, (Join-Path $tool 'PeerPressure-starten.cmd') -Destination $pkg
Copy-Item (Join-Path $root 'LICENSE'), (Join-Path $root 'project.config.json') -Destination $pkg
foreach ($f in 'networks.json', 'games.json', 'LICENSE') { Copy-Item (Join-Path $root "data\$f") -Destination (Join-Path $pkg 'data') }

$blob = "$($config.repo)/blob/main"
$readme = Get-Content -Raw -Encoding UTF8 (Join-Path $tool 'README.md')
$readme = $readme -replace '\]\(\.\./', "]($blob/"
[IO.File]::WriteAllText((Join-Path $pkg 'README.md'), $readme, (New-Object Text.UTF8Encoding $false))

# Das Skript muss fuer Windows PowerShell 5.1 als UTF-8 mit BOM und CRLF vorliegen.
$bytes = [IO.File]::ReadAllBytes((Join-Path $pkg 'PeerPressure.ps1'))
if ($bytes.Length -lt 3 -or $bytes[0] -ne 0xEF -or $bytes[1] -ne 0xBB -or $bytes[2] -ne 0xBF) { throw 'PeerPressure.ps1 ohne UTF-8-BOM.' }
$text = [Text.Encoding]::UTF8.GetString($bytes)
if ($text -match "(?<!`r)`n") { throw 'PeerPressure.ps1 hat LF statt CRLF (git config core.autocrlf / .gitattributes pruefen).' }

$zip = Join-Path $OutDir 'PeerPressure.zip'
if (Test-Path $zip) { Remove-Item -Force $zip }
# Selbst packen statt Compress-Archive: Windows PowerShell 5.1 schreibt dort "\" als
# Pfadtrenner ins ZIP, was manche Entpacker falsch verstehen. Der ZIP-Standard verlangt "/".
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::Open($zip, [IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($file in Get-ChildItem -Recurse -File $stage | Sort-Object FullName) {
        $name = $file.FullName.Substring($stage.Length + 1).Replace('\', '/')
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $file.FullName, $name, [IO.Compression.CompressionLevel]::Optimal)
    }
}
finally { $archive.Dispose() }
Remove-Item -Recurse -Force $stage

$hash = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLowerInvariant()
Set-Content -Encoding Ascii -Path "$zip.sha256" -Value "$hash  PeerPressure.zip"
Write-Host "Paket: $zip (Tool $toolVersion, SHA256 $hash)"
