<#
.SYNOPSIS
    PeerPressure Mess-Tool: findet die Verbindung eines Spiels und misst Paketverlust,
    Latenz und Jitter pro Hop (aehnlich wie WinMTR/mtr).

.DESCRIPTION
    Was dieses Skript tut – Schritt fuer Schritt:

      1. Es zeigt alle laufenden Programme mit aktiven Netzwerkverbindungen an.
         Bekannte Spiele (aus data/games.json) stehen oben, alle anderen sind trotzdem waehlbar.
      2. Fuer das gewaehlte Programm liest es die TCP-Verbindungen aus (Get-NetTCPConnection)
         und bewertet sie: Web-Ports (80/443) und CDN-Netze zaehlen wenig, ungewoehnliche Ports,
         lange und mehrfache Verbindungen zaehlen viel. Du bestaetigst die Auswahl.
      3. Optional – nur wenn du zustimmst – schlaegt es per DNS Hostnamen und Netz (AS-Nummer)
         der Router/Server nach (Reverse-DNS und Team Cymru). Private Adressen werden nie gesendet.
      4. Es misst jedes gewaehlte Ziel NACHEINANDER: Pings mit steigender TTL an jeden Hop,
         einmal pro Sekunde, standardmaessig 5 Minuten lang. Antwortet das Ziel nicht auf Pings,
         misst es zusaetzlich die TCP-Verbindungszeit zum Spielport.
      5. Es speichert das Ergebnis als JSON (fuer den Analyzer auf der Webseite) und als lesbaren
         Text – auf Wunsch zusaetzlich anonymisiert. Es wird NICHTS automatisch verschickt.

    Es sind KEINE Administratorrechte noetig.

.PARAMETER Target
    Eine oder mehrere Ziel-IPs. Ohne Angabe fragt das Skript interaktiv.
.PARAMETER Port
    Zielport (fuer die TCP-Messung, falls das Ziel nicht auf Pings antwortet).
.PARAMETER Duration
    Messdauer pro Ziel in Sekunden (Standard: 300 = 5 Minuten).
.PARAMETER Reference
    Zusaetzlich das Vergleichsziel 1.1.1.1 messen.
.PARAMETER Lookup
    'ask' (Standard), 'yes' oder 'no': Netz-Infos per DNS nachschlagen.
.PARAMETER Anonymize
    Zusaetzlich eine anonymisierte Fassung speichern (ohne Rueckfrage).
.PARAMETER OutDir
    Zielordner fuer die Ergebnisse (Standard: Dokumente\PeerPressure).

.EXAMPLE
    .\PeerPressure.ps1
    Interaktiver Modus: Programm waehlen, Verbindung bestaetigen, messen.
.EXAMPLE
    .\PeerPressure.ps1 -Target 80.239.145.96 -Port 55021 -Duration 600 -Reference
#>
[CmdletBinding()]
param(
    [string[]]$Target,
    [int]$Port = 0,
    [ValidateRange(10, 7200)][int]$Duration = 300,
    [ValidateRange(200, 10000)][int]$IntervalMs = 1000,
    [switch]$Reference,
    [ValidateSet('ask', 'yes', 'no')][string]$Lookup = 'ask',
    [switch]$Anonymize,
    [string]$OutDir,
    [ValidateRange(1, 64)][int]$MaxHops = 30,
    [switch]$SkipObserve
)

Set-StrictMode -Version 1
$ErrorActionPreference = 'Stop'

$script:ToolVersion = '0.1.0'
$script:ReferenceTarget = '1.1.1.1'
$script:WebPorts = @(80, 443, 8080, 8443)

# =====================================================================================
#  Projekt-Einstellungen (Name, Webseite). Werden aus project.config.json gelesen, wenn
#  das Skript im Projektordner liegt; sonst gelten diese Standardwerte.
# =====================================================================================
function Get-PPConfig {
    $cfg = [ordered]@{
        name     = 'PeerPressure'
        siteUrl  = 'https://letsI-MA.github.io'
        basePath = '/peerpressure/'
        repo     = 'https://github.com/letsI-MA/peerpressure'
    }
    foreach ($p in @((Join-Path $PSScriptRoot 'project.config.json'), (Join-Path $PSScriptRoot '..\project.config.json'))) {
        if (Test-Path $p) {
            $json = Get-Content -Raw -Encoding UTF8 $p | ConvertFrom-Json
            foreach ($k in @('name', 'siteUrl', 'basePath', 'repo')) {
                if ($json.PSObject.Properties[$k]) { $cfg[$k] = $json.$k }
            }
            break
        }
    }
    $cfg['analyzerUrl'] = ($cfg.siteUrl.TrimEnd('/') + $cfg.basePath + 'analyzer/')
    $cfg['issueGameUrl'] = ($cfg.repo + '/issues/new?template=spiel-melden.yml')
    return $cfg
}

# Hilfsfunktion: Eigenschaft eines JSON-Objekts lesen, ohne Fehler wenn sie fehlt.
function Get-PPProp($Object, [string]$Name, $Default = $null) {
    if ($null -eq $Object) { return $Default }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $Default
}

# =====================================================================================
#  Daten laden (games.json, networks.json). Fehlen sie, funktioniert alles trotzdem –
#  nur ohne schoene Namen.
# =====================================================================================
function Import-PPData {
    $data = @{ Games = @(); Networks = @() }
    foreach ($dir in @((Join-Path $PSScriptRoot 'data'), (Join-Path $PSScriptRoot '..\data'))) {
        $g = Join-Path $dir 'games.json'
        $n = Join-Path $dir 'networks.json'
        if ((Test-Path $g) -or (Test-Path $n)) {
            if (Test-Path $g) { $data.Games = @((Get-Content -Raw -Encoding UTF8 $g | ConvertFrom-Json).games) }
            if (Test-Path $n) { $data.Networks = @((Get-Content -Raw -Encoding UTF8 $n | ConvertFrom-Json).networks) }
            break
        }
    }
    return $data
}

# =====================================================================================
#  IP-Hilfsfunktionen
# =====================================================================================

# Ordnet eine Adresse ein: public, private, cgnat, loopback, linklocal oder invalid.
function Get-PPIpClass([string]$Ip) {
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($Ip, [ref]$addr)) { return 'invalid' }
    $b = $addr.GetAddressBytes()
    if ($addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        if ($b[0] -eq 10) { return 'private' }
        if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return 'private' }
        if ($b[0] -eq 192 -and $b[1] -eq 168) { return 'private' }
        if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return 'cgnat' }
        if ($b[0] -eq 127) { return 'loopback' }
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return 'linklocal' }
        if ($b[0] -eq 0) { return 'private' }
        return 'public'
    }
    if ($addr.IsIPv6LinkLocal) { return 'linklocal' }
    if ([System.Net.IPAddress]::IsLoopback($addr)) { return 'loopback' }
    if (($b[0] -band 0xFE) -eq 0xFC) { return 'private' }  # fc00::/7
    if ($addr.IsIPv4MappedToIPv6) { return (Get-PPIpClass $addr.MapToIPv4().ToString()) }
    return 'public'
}

function Test-PPPublicIp([string]$Ip) { return (Get-PPIpClass $Ip) -eq 'public' }

# Liegt die Adresse im Netz (CIDR, z. B. 80.239.128.0/18)?
function Test-PPIpInCidr([string]$Ip, [string]$Cidr) {
    $parts = $Cidr.Split('/')
    $a = $null; $n = $null
    if (-not [System.Net.IPAddress]::TryParse($Ip, [ref]$a)) { return $false }
    if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$n)) { return $false }
    if ($a.AddressFamily -ne $n.AddressFamily) { return $false }
    $ab = $a.GetAddressBytes(); $nb = $n.GetAddressBytes()
    $bits = if ($parts.Count -gt 1) { [int]$parts[1] } else { $ab.Length * 8 }
    for ($i = 0; $i -lt $ab.Length -and $bits -gt 0; $i++) {
        $take = [Math]::Min(8, $bits)
        $mask = (0xFF -shl (8 - $take)) -band 0xFF
        if (($ab[$i] -band $mask) -ne ($nb[$i] -band $mask)) { return $false }
        $bits -= $take
    }
    return $true
}

# Letzten Teil einer IP maskieren (zum Anonymisieren): 62.155.243.55 -> 62.155.243.x
function Get-PPMaskedIp([string]$Ip) {
    $a = $null
    if (-not [System.Net.IPAddress]::TryParse($Ip, [ref]$a)) { return 'x' }
    if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $p = $Ip.Split('.'); return "$($p[0]).$($p[1]).$($p[2]).x"
    }
    $g = ($Ip -split ':' | Where-Object { $_ -ne '' } | Select-Object -First 3) -join ':'
    return "$g::x"
}

# =====================================================================================
#  Netz- und Spiel-Zuordnung aus den lokalen Daten
# =====================================================================================

# Findet den Netz-Eintrag zu einer Adresse: per AS-Nummer, Hostname-Domain oder IP-Bereich.
function Find-PPNetwork($Data, [string]$Ip, $Asn = $null, [string]$HostName = $null) {
    foreach ($net in $Data.Networks) {
        if ($null -ne $Asn -and (@(Get-PPProp $net 'asn' @()) -contains [int]$Asn)) { return $net }
    }
    if ($HostName) {
        $h = $HostName.ToLowerInvariant().TrimEnd('.')
        foreach ($net in $Data.Networks) {
            foreach ($d in @(Get-PPProp $net 'rdns' @())) {
                if ($h -eq $d -or $h.EndsWith(".$d")) { return $net }
            }
        }
    }
    if ($Ip) {
        foreach ($net in $Data.Networks) {
            foreach ($r in @(Get-PPProp $net 'ranges' @())) {
                if (Test-PPIpInCidr $Ip $r) { return $net }
            }
        }
    }
    return $null
}

# Spiel zu einem Prozessnamen (z. B. "ffxiv_dx11" oder "ffxiv_dx11.exe").
function Find-PPGameByProcess($Data, [string]$ProcessName) {
    $exe = $ProcessName.ToLowerInvariant()
    if (-not $exe.EndsWith('.exe')) { $exe += '.exe' }
    foreach ($g in $Data.Games) {
        foreach ($p in @(Get-PPProp $g 'processes' @())) {
            if ($p.ToLowerInvariant() -eq $exe) { return $g }
        }
    }
    return $null
}

# Port-Angaben wie "55000-55100", "55000+", "ca. 55000+", "3074" in Bereiche umwandeln.
function ConvertTo-PPPortRanges([string]$Text) {
    $ranges = @()
    if (-not $Text) { return , $ranges }
    foreach ($m in [regex]::Matches($Text, '(\d{2,5})\s*(?:-\s*(\d{2,5})|(\+))?')) {
        $lo = [int]$m.Groups[1].Value
        $hi = $lo
        if ($m.Groups[2].Success) { $hi = [int]$m.Groups[2].Value }
        elseif ($m.Groups[3].Success) { $hi = 65535 }
        $ranges += , @($lo, $hi)
    }
    return , $ranges
}

function Test-PPPortInRanges([int]$PortNumber, $Ranges) {
    foreach ($r in $Ranges) { if ($PortNumber -ge $r[0] -and $PortNumber -le $r[1]) { return $true } }
    return $false
}

# Bekannte Server-Adresse des Spiels (aus games.json)?
function Test-PPKnownGameServer($Game, [string]$Ip) {
    if ($null -eq $Game) { return $false }
    foreach ($s in @(Get-PPProp $Game 'servers' @())) {
        if (@(Get-PPProp $s 'ips' @()) -contains $Ip) { return $true }
        foreach ($r in @(Get-PPProp $s 'ranges' @())) { if (Test-PPIpInCidr $Ip $r) { return $true } }
    }
    return $false
}

# =====================================================================================
#  Prozesse und Verbindungen (ohne Adminrechte)
# =====================================================================================

# Alle Programme mit aktiven Netzwerkverbindungen, bekannte Spiele zuerst.
function Get-PPNetworkProcesses($Data) {
    $tcp = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
            Where-Object { (Get-PPIpClass $_.RemoteAddress) -notin @('loopback', 'invalid') })
    $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
            Where-Object { $_.LocalAddress -notin @('127.0.0.1', '::1') })
    $procs = @{}
    foreach ($p in Get-Process) { $procs[[int]$p.Id] = $p.ProcessName }

    $ids = @($tcp | ForEach-Object { [int]$_.OwningProcess }) + @($udp | ForEach-Object { [int]$_.OwningProcess }) |
        Sort-Object -Unique | Where-Object { $_ -gt 4 -and $_ -ne $PID }
    $list = foreach ($id in $ids) {
        $name = $procs[$id]
        if (-not $name) { continue }
        $game = Find-PPGameByProcess $Data $name
        [pscustomobject]@{
            ProcessId = $id
            Name      = $name
            Tcp       = @($tcp | Where-Object { $_.OwningProcess -eq $id }).Count
            Udp       = @($udp | Where-Object { $_.OwningProcess -eq $id }).Count
            Game      = $game
            GameName  = $(if ($game) { $game.name } else { '' })
        }
    }
    return @($list | Sort-Object @{ Expression = { [int]($null -ne $_.Game) }; Descending = $true }, @{ Expression = 'Tcp'; Descending = $true }, Name)
}

# Aktive TCP-Verbindungen eines Prozesses (ohne Loopback).
function Get-PPTcpConnections([int]$ProcessId) {
    return @(Get-NetTCPConnection -OwningProcess $ProcessId -State Established -ErrorAction SilentlyContinue |
            Where-Object { (Get-PPIpClass $_.RemoteAddress) -notin @('loopback', 'invalid') } |
            Select-Object RemoteAddress, RemotePort, LocalPort, CreationTime)
}

# Beobachtet die Verbindungen einige Sekunden: welche bestehen dauerhaft?
function Watch-PPConnections([int]$ProcessId, [int]$Seconds = 10) {
    $presence = @{}
    $all = @{}
    for ($i = 1; $i -le $Seconds; $i++) {
        Write-Progress -Activity 'Beobachte Verbindungen' -Status "$i von $Seconds Sekunden" -PercentComplete ($i * 100 / $Seconds)
        foreach ($c in Get-PPTcpConnections $ProcessId) {
            $key = "$($c.RemoteAddress)|$($c.RemotePort)|$($c.LocalPort)"
            if (-not $presence.ContainsKey($key)) { $presence[$key] = 0 }
            $presence[$key]++
            $all[$key] = $c
        }
        Start-Sleep -Seconds 1
    }
    Write-Progress -Activity 'Beobachte Verbindungen' -Completed
    return @{ Samples = $Seconds; Presence = $presence; Connections = @($all.Values) }
}

# =====================================================================================
#  Heuristik: Welche Verbindung ist wahrscheinlich die Spielverbindung?
#  Jede Regel vergibt Plus- oder Minuspunkte und eine Begruendung, die angezeigt wird.
# =====================================================================================
function Get-PPCandidates {
    param($Connections, $Observation, $Game, $Data, $NetInfo = @{})
    $now = Get-Date
    $gameRanges = @()
    if ($Game) { foreach ($c in @(Get-PPProp $Game 'connections' @())) { $gameRanges += ConvertTo-PPPortRanges (Get-PPProp $c 'ports' '') } }

    $byIp = $Connections | Group-Object RemoteAddress
    $result = foreach ($grp in $byIp) {
        $ip = $grp.Name
        $conns = @($grp.Group)
        $ports = @($conns | ForEach-Object { [int]$_.RemotePort } | Sort-Object -Unique)
        $nonWeb = @($ports | Where-Object { $script:WebPorts -notcontains $_ })
        $port = if ($nonWeb.Count) { $nonWeb[0] } else { $ports[0] }
        $score = 0
        $reasons = New-Object System.Collections.Generic.List[string]

        if ($nonWeb.Count -eq 0) { $score -= 40; $reasons.Add('nur Web-Ports (meist Launcher, Shop, Updates)') }
        elseif ($gameRanges.Count -and (Test-PPPortInRanges $port $gameRanges)) { $score += 40; $reasons.Add("Port $port passt zu $($Game.name)") }
        elseif ($port -ge 1024) { $score += 20; $reasons.Add("ungewoehnlicher Port $port") }

        if (Test-PPKnownGameServer $Game $ip) { $score += 40; $reasons.Add("bekannte Server-Adresse von $($Game.name)") }

        $cls = Get-PPIpClass $ip
        if ($cls -ne 'public') { $score -= 30; $reasons.Add('Adresse im lokalen Netz') }

        $info = $NetInfo[$ip]
        $net = Find-PPNetwork $Data $ip $(if ($info) { $info.Asn } else { $null }) $(if ($info) { $info.Host } else { $null })
        if ($net) {
            switch ($net.type) {
                'cdn' { $score -= 30; $reasons.Add("CDN-Netz ($($net.name))") }
                'game' { $score += 25; $reasons.Add("Spiele-Netz ($($net.name))") }
                { $_ -in @('cloud', 'hoster') } { $score += 5; $reasons.Add("Rechenzentrum ($($net.name))") }
            }
        }
        if ($info -and $info.Host -and $info.Host -match 'akamai|cloudfront|fastly|edgecast|cdn') {
            $score -= 20; $reasons.Add("Hostname deutet auf CDN ($($info.Host))")
        }

        $oldest = ($conns | Measure-Object -Property CreationTime -Minimum).Minimum
        if ($oldest) {
            $minutes = [Math]::Floor(($now - $oldest).TotalMinutes)
            if ($minutes -ge 10) { $score += 20; $reasons.Add("seit $minutes Min. verbunden") }
            elseif ($minutes -ge 1) { $score += 10; $reasons.Add("seit $minutes Min. verbunden") }
        }
        if ($conns.Count -gt 1) {
            $score += [Math]::Min(20, 10 * ($conns.Count - 1)); $reasons.Add("$($conns.Count) Verbindungen zu dieser Adresse")
        }
        if ($Observation) {
            $seen = 0
            foreach ($c in $conns) {
                $k = "$($c.RemoteAddress)|$($c.RemotePort)|$($c.LocalPort)"
                if ($Observation.Presence.ContainsKey($k)) { $seen = [Math]::Max($seen, $Observation.Presence[$k]) }
            }
            $ratio = $seen / [Math]::Max(1, $Observation.Samples)
            if ($ratio -ge 0.99) { $score += 15; $reasons.Add('waehrend der Beobachtung durchgehend verbunden') }
            elseif ($ratio -lt 0.5) { $score -= 15; $reasons.Add('nur kurz verbunden') }
        }
        [pscustomobject]@{
            Ip       = $ip
            Port     = $port
            Ports    = $ports
            Score    = $score
            Reasons  = @($reasons)
            Network  = $net
        }
    }
    return @($result | Sort-Object Score -Descending)
}

# Ist die Spielverbindung eindeutig? (fuer den games.json-Vorschlag)
function Test-PPClearCandidate($Candidates) {
    if (-not $Candidates -or $Candidates.Count -eq 0) { return $false }
    $top = $Candidates[0]
    if ($top.Score -lt 40) { return $false }
    if ($Candidates.Count -gt 1 -and ($top.Score - $Candidates[1].Score) -lt 25) { return $false }
    return $true
}

# =====================================================================================
#  Optionale Netz-Infos per DNS (NUR nach Zustimmung). Private Adressen werden nie gesendet.
#   - Reverse-DNS: ueber deinen eingestellten DNS-Server (meist Router/Provider)
#   - AS-Nummer: Team Cymru (origin.asn.cymru.com / origin6.asn.cymru.com) per DNS-TXT
# =====================================================================================
$script:LookupCache = @{}

function Get-PPCymruName([string]$Ip) {
    $a = [System.Net.IPAddress]::Parse($Ip)
    $bytes = $a.GetAddressBytes()
    if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        [array]::Reverse($bytes)
        return (($bytes | ForEach-Object { $_.ToString() }) -join '.') + '.origin.asn.cymru.com'
    }
    $nibbles = foreach ($b in $bytes) { '{0:x}' -f ($b -shr 4); '{0:x}' -f ($b -band 0xF) }
    [array]::Reverse($nibbles)
    return ($nibbles -join '.') + '.origin6.asn.cymru.com'
}

function Resolve-PPTxt([string]$Name) {
    try {
        $r = Resolve-DnsName -Name $Name -Type TXT -DnsOnly -QuickTimeout -ErrorAction Stop |
            Where-Object { $_.Type -eq 'TXT' } | Select-Object -First 1
        if ($r) { return ($r.Strings -join '') }
    } catch { }
    return $null
}

# Liefert @{ Asn; AsName; Host } fuer eine oeffentliche Adresse (gecacht).
function Resolve-PPNetInfo([string]$Ip) {
    if (-not (Test-PPPublicIp $Ip)) { return $null }
    if ($script:LookupCache.ContainsKey($Ip)) { return $script:LookupCache[$Ip] }
    $info = @{ Asn = $null; AsName = $null; Host = $null }
    try {
        $ptr = Resolve-DnsName -Name $Ip -Type PTR -DnsOnly -QuickTimeout -ErrorAction Stop |
            Where-Object { $_.Type -eq 'PTR' } | Select-Object -First 1
        if ($ptr) { $info.Host = $ptr.NameHost }
    } catch { }
    $origin = Resolve-PPTxt (Get-PPCymruName $Ip)
    if ($origin -match '^\s*(\d+)') {
        $info.Asn = [int]$Matches[1]
        $desc = Resolve-PPTxt "AS$($info.Asn).asn.cymru.com"
        if ($desc) { $info.AsName = ($desc.Split('|')[-1]).Trim() }
    }
    $script:LookupCache[$Ip] = $info
    return $info
}

# =====================================================================================
#  Messung. Kleine C#-Hilfsklasse, weil .NET bei "TTL abgelaufen"-Antworten keine Laufzeit
#  liefert: Die Zeit wird deshalb mit einer Stoppuhr gemessen. Die Pings an alle Hops laufen
#  gleichzeitig (asynchron), damit ein stummer Hop die anderen nicht aufhaelt.
# =====================================================================================
$script:ProbeSource = @'
using System;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading.Tasks;

namespace PeerPressure {
    public class ProbeResult {
        public int Ttl;
        public string Address;   // antwortender Router bzw. Ziel (null = keine Antwort)
        public double Rtt;       // Millisekunden, -1 = keine Antwort
        public string Status;    // Success, TtlExpired, TimedOut, ...
    }

    public static class Probe {
        private static readonly byte[] Payload = new byte[32];

        // Sendet je einen Ping mit den angegebenen TTL-Werten gleichzeitig an das Ziel.
        public static ProbeResult[] Ttls(string target, int[] ttls, int timeoutMs) {
            IPAddress address = IPAddress.Parse(target);
            Task<ProbeResult>[] tasks = new Task<ProbeResult>[ttls.Length];
            for (int i = 0; i < ttls.Length; i++) {
                tasks[i] = One(address, ttls[i], timeoutMs);
            }
            Task.WaitAll(tasks);
            ProbeResult[] results = new ProbeResult[ttls.Length];
            for (int i = 0; i < ttls.Length; i++) results[i] = tasks[i].Result;
            return results;
        }

        private static Task<ProbeResult> One(IPAddress address, int ttl, int timeoutMs) {
            Ping ping = new Ping();
            Stopwatch sw = Stopwatch.StartNew();
            return ping.SendPingAsync(address, timeoutMs, Payload, new PingOptions(ttl, true)).ContinueWith(t => {
                sw.Stop();
                ProbeResult r = new ProbeResult();
                r.Ttl = ttl;
                r.Rtt = -1;
                try {
                    if (t.IsFaulted) {
                        r.Status = "Error";
                    } else {
                        PingReply reply = t.Result;
                        r.Status = reply.Status.ToString();
                        if (reply.Status == IPStatus.Success || reply.Status == IPStatus.TtlExpired) {
                            r.Address = reply.Address.ToString();
                            r.Rtt = sw.Elapsed.TotalMilliseconds;
                        }
                    }
                } finally {
                    ping.Dispose();
                }
                return r;
            }, TaskContinuationOptions.ExecuteSynchronously);
        }

        // Dauer eines TCP-Verbindungsaufbaus in ms (-1 = fehlgeschlagen). Die Verbindung wird sofort wieder geschlossen.
        public static double TcpConnect(string target, int port, int timeoutMs) {
            IPAddress address = IPAddress.Parse(target);
            using (TcpClient client = new TcpClient(address.AddressFamily)) {
                Stopwatch sw = Stopwatch.StartNew();
                try {
                    Task t = client.ConnectAsync(address, port);
                    if (!t.Wait(timeoutMs)) return -1;
                    sw.Stop();
                    return client.Connected ? sw.Elapsed.TotalMilliseconds : -1;
                } catch {
                    return -1;
                }
            }
        }
    }
}
'@

function Initialize-PPProbe {
    if (-not ('PeerPressure.Probe' -as [type])) {
        Add-Type -TypeDefinition $script:ProbeSource -Language CSharp
    }
}

# Statistik ueber eine Liste von Laufzeiten.
function Get-PPStats([int]$Sent, $Rtts, $Last) {
    $recv = @($Rtts).Count
    $o = [ordered]@{
        sent = $Sent; recv = $recv
        lossPct = $(if ($Sent -gt 0) { [Math]::Round(100.0 * ($Sent - $recv) / $Sent, 1) } else { 0 })
        last = $null; best = $null; avg = $null; worst = $null; stdev = $null
    }
    if ($recv -gt 0) {
        $m = $Rtts | Measure-Object -Average -Minimum -Maximum
        $avg = $m.Average
        $var = 0.0
        foreach ($x in $Rtts) { $var += ($x - $avg) * ($x - $avg) }
        $o.last = [Math]::Round([double]$Last, 1)
        $o.best = [Math]::Round($m.Minimum, 1)
        $o.avg = [Math]::Round($avg, 1)
        $o.worst = [Math]::Round($m.Maximum, 1)
        $o.stdev = [Math]::Round([Math]::Sqrt($var / $recv), 1)
    }
    return $o
}

# Weg zum Ziel ermitteln: Pings mit TTL 1..MaxHops (3 Runden, alle gleichzeitig).
function Find-PPRoute([string]$TargetIp, [int]$MaxHops) {
    $addr = @{}
    $successTtl = $null
    $ttls = [int[]](1..$MaxHops)
    for ($round = 1; $round -le 3; $round++) {
        Write-Progress -Activity "Ermittle Route zu $TargetIp" -Status "Runde $round von 3" -PercentComplete ($round * 33)
        foreach ($r in [PeerPressure.Probe]::Ttls($TargetIp, $ttls, 1000)) {
            if ($r.Status -eq 'Success') {
                if ($null -eq $successTtl -or $r.Ttl -lt $successTtl) { $successTtl = $r.Ttl }
            } elseif ($r.Address -and -not $addr.ContainsKey($r.Ttl)) {
                $addr[$r.Ttl] = $r.Address
            }
        }
    }
    Write-Progress -Activity "Ermittle Route zu $TargetIp" -Completed
    if ($null -ne $successTtl) {
        $hopCount = $successTtl; $reached = $true
    } else {
        # Ziel antwortet nicht: bis zum letzten antwortenden Hop + 1 (Platzhalter fuer das Ziel)
        $last = 0
        foreach ($k in $addr.Keys) { if ($k -gt $last) { $last = $k } }
        $hopCount = [Math]::Min($MaxHops, $last + 1); $reached = $false
    }
    $hops = foreach ($ttl in 1..$hopCount) {
        $ip = $addr[$ttl]
        if ($ttl -eq $hopCount) { $ip = $TargetIp }
        @{ Ttl = $ttl; Ip = $ip }
    }
    return @{ Hops = @($hops); Reached = $reached }
}

# Ein Ziel messen. Liefert ein Objekt im Format "peerpressure-trace" (siehe docs/tool-json-format.md).
function Measure-PPTarget {
    param(
        [string]$TargetIp, [int]$TargetPort = 0, [int]$Seconds = 300, [int]$Interval = 1000,
        [string]$Role = 'game', $Game = $null, [string]$ProcessName = $null,
        [bool]$DoLookup = $false, $Data, [int]$Hops = 30
    )
    Initialize-PPProbe
    $started = Get-Date
    $route = Find-PPRoute $TargetIp $Hops
    $count = $route.Hops.Count
    $ttls = [int[]](1..$count)
    $hopIp = @{}; foreach ($h in $route.Hops) { $hopIp[$h.Ttl] = $h.Ip }
    $rtts = @{}; $last = @{}
    foreach ($t in $ttls) { $rtts[$t] = New-Object System.Collections.Generic.List[double]; $last[$t] = $null }

    $tcpOn = (-not $route.Reached) -and $TargetPort -gt 0
    $tcpRtts = New-Object System.Collections.Generic.List[double]
    $tcpSent = 0

    $cycles = [Math]::Max(1, [int]([Math]::Floor($Seconds * 1000 / $Interval)))
    $sent = 0
    $timeout = [Math]::Min(1000, $Interval)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    for ($c = 1; $c -le $cycles; $c++) {
        $cycleStart = $sw.ElapsedMilliseconds
        foreach ($r in [PeerPressure.Probe]::Ttls($TargetIp, $ttls, $timeout)) {
            if ($r.Rtt -ge 0) {
                $rtts[$r.Ttl].Add($r.Rtt); $last[$r.Ttl] = $r.Rtt
                if (-not $hopIp[$r.Ttl]) { $hopIp[$r.Ttl] = $r.Address }
            }
        }
        $sent++
        # TCP-Messung nur, wenn das Ziel nicht auf Pings antwortet: alle 5 Sekunden ein Verbindungsaufbau.
        if ($tcpOn -and ($c % 5 -eq 1)) {
            $tcpSent++
            $ms = [PeerPressure.Probe]::TcpConnect($TargetIp, $TargetPort, 2000)
            if ($ms -ge 0) { $tcpRtts.Add($ms) }
        }

        $tgt = $rtts[$count]
        $lossNow = [Math]::Round(100.0 * ($sent - $tgt.Count) / $sent, 1)
        $remain = [TimeSpan]::FromMilliseconds(($cycles - $c) * $Interval)
        Write-Progress -Activity "Messe $TargetIp ($count Hops)" `
            -Status ("Ziel: Verlust {0} %  |  noch {1:mm\:ss}  |  Q = vorzeitig beenden" -f $lossNow, $remain) `
            -PercentComplete ($c * 100 / $cycles)

        if (Test-PPQuitKey) { break }
        $wait = $Interval - ($sw.ElapsedMilliseconds - $cycleStart)
        if ($wait -gt 0 -and $c -lt $cycles) { Start-Sleep -Milliseconds $wait }
    }
    Write-Progress -Activity "Messe $TargetIp" -Completed
    $elapsed = [int]$sw.Elapsed.TotalSeconds

    $hopsOut = foreach ($t in $ttls) {
        $ip = $hopIp[$t]
        $info = $null
        if ($DoLookup -and $ip) { $info = Resolve-PPNetInfo $ip }
        $st = Get-PPStats $sent $rtts[$t] $last[$t]
        $h = [ordered]@{
            hop = $t; ip = $ip
            host = $(if ($info) { $info.Host } else { $null })
            asn = $(if ($info) { $info.Asn } else { $null })
            asName = $(if ($info) { $info.AsName } else { $null })
        }
        foreach ($k in $st.Keys) { $h[$k] = $st[$k] }
        if (-not $ip) { $h.recv = 0 }
        $h
    }

    $tcp = $null
    if ($tcpOn) {
        $ts = Get-PPStats $tcpSent $tcpRtts $(if ($tcpRtts.Count) { $tcpRtts[$tcpRtts.Count - 1] } else { $null })
        $tcp = [ordered]@{ port = $TargetPort; sent = $tcpSent; ok = $ts.recv; lossPct = $ts.lossPct; best = $ts.best; avg = $ts.avg; worst = $ts.worst; stdev = $ts.stdev }
    }

    return [ordered]@{
        format      = 'peerpressure-trace'
        version     = 1
        tool        = [ordered]@{ name = (Get-PPConfig).name; version = $script:ToolVersion }
        startedAt   = $started.ToString('yyyy-MM-ddTHH:mm:sszzz')
        durationSec = $elapsed
        intervalMs  = $Interval
        anonymized  = $false
        target      = [ordered]@{
            ip       = $TargetIp
            host     = $null
            port     = $(if ($TargetPort -gt 0) { $TargetPort } else { $null })
            protocol = $(if ($TargetPort -gt 0) { 'TCP' } else { $null })
            gameId   = $(if ($Game) { $Game.id } else { $null })
            process  = $(if ($ProcessName) { "$ProcessName.exe" } else { $null })
            role     = $Role
        }
        asLookup    = $DoLookup
        hops        = @($hopsOut)
        tcp         = $tcp
    }
}

# Wurde "Q" gedrueckt? (Funktioniert nur in einer echten Konsole.)
function Test-PPQuitKey {
    try {
        while ([Console]::KeyAvailable) {
            $k = [Console]::ReadKey($true)
            if ($k.Key -eq 'Q') { return $true }
        }
    } catch { }
    return $false
}

# =====================================================================================
#  Anonymisieren (gleiche Regeln wie im Analyzer): Heimnetz entfernen, erste zwei
#  oeffentliche Hops maskieren, Hostnamen dort entfernen.
# =====================================================================================
function ConvertTo-PPAnonymous($Trace, [int]$IspHops = 2) {
    $json = $Trace | ConvertTo-Json -Depth 8
    $copy = $json | ConvertFrom-Json
    $masked = 0
    foreach ($h in $copy.hops) {
        $cls = if ($h.ip) { Get-PPIpClass $h.ip } else { 'none' }
        if ($cls -in @('private', 'cgnat', 'loopback', 'linklocal')) {
            $h.ip = $null; $h.host = $null
            $h | Add-Member -NotePropertyName redacted -NotePropertyValue 'private' -Force
        } elseif ($cls -eq 'public' -and $masked -lt $IspHops -and $h.recv -gt 0 -and $h.ip -ne $copy.target.ip) {
            $masked++
            $h.ip = Get-PPMaskedIp $h.ip; $h.host = $null
            $h | Add-Member -NotePropertyName redacted -NotePropertyValue 'isp' -Force
        }
    }
    $copy.anonymized = $true
    $copy.target.process = $null
    return $copy
}

# =====================================================================================
#  Ausgabe: Text im mtr-Report-Format (kann auch der Analyzer lesen)
# =====================================================================================
function Format-PPReport($Trace) {
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $hasAs = @($Trace.hops | Where-Object { $null -ne $_.asn }).Count -gt 0
    $rows = foreach ($h in $Trace.hops) {
        $label = if ((Get-PPProp $h 'redacted') -eq 'private') { '[Heimnetz]' }
        elseif ($h.host -and $h.ip) { "$($h.host) ($($h.ip))" }
        elseif ($h.ip) { $h.ip } elseif ($h.host) { $h.host } else { '???' }
        $as = if ($null -ne $h.asn) { "AS$($h.asn)" } else { 'AS???' }
        @{ H = $h; Label = $label; As = $as }
    }
    $w = [Math]::Max(20, ($rows | ForEach-Object { $_.Label.Length } | Measure-Object -Maximum).Maximum)
    $f = { param($v) if ($null -eq $v) { '0.0' } else { ([double]$v).ToString('0.0', $inv) } }
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("Start: $($Trace.startedAt)")
    $asPad = if ($hasAs) { ' ' * 9 } else { '' }
    $lines.Add(('HOST: {0}{1}  Loss%   Snt   Last    Avg   Best   Wrst  StDev' -f (Get-PPConfig).name.PadRight($w + 1), $asPad))
    foreach ($r in $rows) {
        $h = $r.H
        $loss = if ($h.lossPct -ge 100) { '100.0' } else { ([double]$h.lossPct).ToString('0.0', $inv) + '%' }
        $prefix = if ($hasAs) { "{0,3}. {1,-8} " -f $h.hop, $r.As } else { "{0,3}.|-- " -f $h.hop }
        $lines.Add(('{0}{1}  {2,6} {3,5} {4,6} {5,6} {6,6} {7,6} {8,6}' -f $prefix, $r.Label.PadRight($w), $loss, $h.sent,
                (& $f $h.last), (& $f $h.avg), (& $f $h.best), (& $f $h.worst), (& $f $h.stdev)))
    }
    if ($Trace.tcp) {
        $t = $Trace.tcp
        $lines.Add(('# TCP-Verbindungsaufbau zu Port {0}: {1}/{2} ok, Verlust {3} %, Avg {4} ms' -f $t.port, $t.ok, $t.sent, $t.lossPct, (& $f $t.avg)))
    }
    return ($lines -join "`r`n")
}

# Datei als UTF-8 ohne BOM schreiben.
function Save-PPText([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding $false))
}

function ConvertTo-PPJson($Traces) {
    $traces = @($Traces)
    if ($traces.Count -eq 1) { return ($traces[0] | ConvertTo-Json -Depth 8) }
    $batch = [ordered]@{
        format = 'peerpressure-batch'; version = 1
        tool   = [ordered]@{ name = (Get-PPConfig).name; version = $script:ToolVersion }
        traces = $traces
    }
    return ($batch | ConvertTo-Json -Depth 10)
}

# Speichert JSON + Text (und optional anonymisiert). Gibt die Dateipfade zurueck.
function Save-PPResults($Traces, [string]$Directory, [bool]$WithAnonymous) {
    if (-not (Test-Path $Directory)) { New-Item -ItemType Directory -Path $Directory | Out-Null }
    $stamp = (Get-Date).ToString('yyyy-MM-dd_HH-mm-ss')
    $base = Join-Path $Directory "peerpressure-$stamp"
    $files = @()
    Save-PPText "$base.json" (ConvertTo-PPJson $Traces); $files += "$base.json"
    Save-PPText "$base.txt" ((@($Traces) | ForEach-Object { Format-PPReport $_ }) -join "`r`n`r`n"); $files += "$base.txt"
    if ($WithAnonymous) {
        $anon = @($Traces | ForEach-Object { ConvertTo-PPAnonymous $_ })
        Save-PPText "$base-anonym.json" (ConvertTo-PPJson $anon); $files += "$base-anonym.json"
        Save-PPText "$base-anonym.txt" (($anon | ForEach-Object { Format-PPReport $_ }) -join "`r`n`r`n"); $files += "$base-anonym.txt"
    }
    return $files
}

# Vorschlag fuer einen neuen Eintrag in data/games.json (wird nur gespeichert, nicht gesendet).
function New-PPGameSuggestion([string]$ProcessName, $Candidate, $Data) {
    $id = ($ProcessName.ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-')
    $net = $Candidate.Network
    return [ordered]@{
        id          = $id
        name        = 'TODO: Name des Spiels/Dienstes'
        processes   = @("$ProcessName.exe")
        connections = @([ordered]@{ protocol = 'TCP'; ports = "$($Candidate.Port)"; purpose = 'Spielverbindung'; status = 'unverified' })
        servers     = @([ordered]@{ region = 'TODO'; ips = @($Candidate.Ip); ranges = @() })
        networks    = @($(if ($net) { $net.id }))
        todo        = @('Name, Region und Ports bestaetigen', 'Quelle angeben')
        sources     = @()
    }
}

# =====================================================================================
#  Interaktive Bedienung
# =====================================================================================
function Read-PPChoice([string]$Prompt, [string]$Default = '') {
    $suffix = if ($Default) { " [$Default]" } else { '' }
    $answer = Read-Host "$Prompt$suffix"
    if ([string]::IsNullOrWhiteSpace($answer)) { return $Default }
    return $answer.Trim()
}

function Read-PPYesNo([string]$Prompt, [bool]$Default = $true) {
    $d = if ($Default) { 'J/n' } else { 'j/N' }
    $a = Read-Host "$Prompt [$d]"
    if ([string]::IsNullOrWhiteSpace($a)) { return $Default }
    return $a.Trim().ToLowerInvariant() -in @('j', 'ja', 'y', 'yes')
}

function Read-PPIp([string]$Prompt) {
    while ($true) {
        $ip = Read-PPChoice $Prompt
        if (-not $ip) { return $null }
        if ((Get-PPIpClass $ip) -ne 'invalid') { return $ip }
        Write-Host '  Das ist keine gueltige IP-Adresse.' -ForegroundColor Yellow
    }
}

function Show-PPIntro($Cfg) {
    Write-Host ''
    Write-Host "=== $($Cfg.name) Mess-Tool $($script:ToolVersion) ===" -ForegroundColor Cyan
    Write-Host 'Misst Paketverlust, Latenz und Jitter auf dem Weg zu deinem Spielserver.'
    Write-Host 'Keine Adminrechte noetig. Es wird nichts automatisch verschickt.'
    Write-Host 'Tipp: Starte das Spiel und gehe auf den Server, BEVOR du misst.'
    Write-Host ''
}

function Request-PPLookupConsent {
    Write-Host ''
    Write-Host 'Netz-Infos nachschlagen? (optional)' -ForegroundColor Cyan
    Write-Host '  Damit kann das Tool Router und Server einem Netz zuordnen (z. B. "Deutsche Telekom").'
    Write-Host '  Dafuer fragt es per DNS nach:'
    Write-Host '   - Hostnamen der Router/Server (ueber deinen DNS-Server, meist Router/Provider)'
    Write-Host '   - AS-Nummer und Netzname bei Team Cymru (origin.asn.cymru.com)'
    Write-Host '  Gesendet werden nur oeffentliche Adressen von Routern und Servern, nie private Adressen.'
    return (Read-PPYesNo '  Einverstanden?' $false)
}

function Select-PPProcessTargets($Data, [bool]$DoLookup) {
    $procs = Get-PPNetworkProcesses $Data
    Write-Host 'Programme mit aktiven Netzwerkverbindungen:' -ForegroundColor Cyan
    Write-Host ('  {0,3}  {1,-28} {2,7} {3,4} {4,4}  {5}' -f 'Nr', 'Programm', 'PID', 'TCP', 'UDP', 'Spiel')
    for ($i = 0; $i -lt $procs.Count; $i++) {
        $p = $procs[$i]
        $color = if ($p.Game) { 'Green' } else { 'Gray' }
        Write-Host ('  {0,3}  {1,-28} {2,7} {3,4} {4,4}  {5}' -f ($i + 1), $p.Name, $p.ProcessId, $p.Tcp, $p.Udp, $p.GameName) -ForegroundColor $color
    }
    Write-Host '    I  IP-Adresse direkt eingeben      Q  Beenden'
    while ($true) {
        $sel = Read-PPChoice 'Auswahl'
        if ($sel -match '^[qQ]$') { return $null }
        if ($sel -match '^[iI]$') {
            $ip = Read-PPIp 'Ziel-IP'
            if (-not $ip) { continue }
            $p = [int](Read-PPChoice 'Zielport (optional, fuer TCP-Messung)' '0')
            return @{ Targets = @(@{ Ip = $ip; Port = $p }); Process = $null; Game = $null; Candidates = @() }
        }
        if ($sel -match '^\d+$' -and [int]$sel -ge 1 -and [int]$sel -le $procs.Count) { break }
        Write-Host '  Bitte eine Nummer aus der Liste, I oder Q eingeben.' -ForegroundColor Yellow
    }
    $proc = $procs[[int]$sel - 1]
    $conns = Get-PPTcpConnections $proc.ProcessId
    if ($conns.Count -eq 0) {
        Write-Host ''
        Write-Host "$($proc.Name) hat keine TCP-Verbindungen - vermutlich nutzt es UDP." -ForegroundColor Yellow
        Write-Host 'Bei UDP zeigt Windows die Gegenstelle nicht direkt an. So findest du die Server-IP:'
        Write-Host '  Windows+R -> resmon -> Reiter "Netzwerk" -> Haken beim Spiel -> "Netzwerkaktivitaet".'
        Write-Host '  Die Adresse mit dauerhaftem Datenverkehr waehrend des Spiels ist meist der Server.'
        $ip = Read-PPIp 'Server-IP eingeben (Enter = abbrechen)'
        if (-not $ip) { return $null }
        return @{ Targets = @(@{ Ip = $ip; Port = 0 }); Process = $proc; Game = $proc.Game; Candidates = @() }
    }

    $obs = $null
    if (-not $SkipObserve) {
        Write-Host ''
        Write-Host 'Beobachte die Verbindungen 10 Sekunden lang (welche bleibt bestehen?) ...'
        $obs = Watch-PPConnections $proc.ProcessId 10
        $conns = @($obs.Connections)
    }
    $netInfo = @{}
    if ($DoLookup) {
        foreach ($ip in ($conns | ForEach-Object { $_.RemoteAddress } | Sort-Object -Unique)) {
            $i = Resolve-PPNetInfo $ip
            if ($i) { $netInfo[$ip] = $i }
        }
    }
    $cands = Get-PPCandidates -Connections $conns -Observation $obs -Game $proc.Game -Data $Data -NetInfo $netInfo

    Write-Host ''
    Write-Host 'Moegliche Spielverbindungen (beste zuerst):' -ForegroundColor Cyan
    for ($i = 0; $i -lt $cands.Count; $i++) {
        $c = $cands[$i]
        $mark = if ($i -eq 0) { '*' } else { ' ' }
        $netName = if ($c.Network) { " [$($c.Network.name)]" } elseif ($netInfo[$c.Ip] -and $netInfo[$c.Ip].AsName) { " [$($netInfo[$c.Ip].AsName)]" } else { '' }
        Write-Host ('  {0}{1,2}  {2}:{3}{4}   Punkte: {5}' -f $mark, ($i + 1), $c.Ip, $c.Port, $netName, $c.Score) -ForegroundColor $(if ($i -eq 0) { 'Green' } else { 'Gray' })
        Write-Host ('        ' + ($c.Reasons -join '; ')) -ForegroundColor DarkGray
    }
    $sel = Read-PPChoice 'Welche messen? Mehrere mit Komma (z. B. 1,3), I = andere IP' '1'
    if ($sel -match '^[iI]$') {
        $ip = Read-PPIp 'Ziel-IP'
        if (-not $ip) { return $null }
        return @{ Targets = @(@{ Ip = $ip; Port = 0 }); Process = $proc; Game = $proc.Game; Candidates = $cands }
    }
    $targets = @()
    foreach ($s in $sel.Split(',')) {
        $n = 0
        if ([int]::TryParse($s.Trim(), [ref]$n) -and $n -ge 1 -and $n -le $cands.Count) {
            $targets += @{ Ip = $cands[$n - 1].Ip; Port = $cands[$n - 1].Port }
        }
    }
    if ($targets.Count -eq 0) { $targets = @(@{ Ip = $cands[0].Ip; Port = $cands[0].Port }) }
    return @{ Targets = $targets; Process = $proc; Game = $proc.Game; Candidates = $cands }
}

function Invoke-PPMain {
    $cfg = Get-PPConfig
    $data = Import-PPData
    Show-PPIntro $cfg
    $interactive = -not $Target

    $doLookup = switch ($Lookup) { 'yes' { $true } 'no' { $false } default { $null } }
    if ($null -eq $doLookup) { $doLookup = Request-PPLookupConsent; Write-Host '' }

    if ($interactive) {
        $sel = Select-PPProcessTargets $data $doLookup
        if (-not $sel) { Write-Host 'Abgebrochen.'; return }
        $useRef = Read-PPYesNo "Vergleichsziel $($script:ReferenceTarget) zusaetzlich messen?" $true
        $minutes = [double](Read-PPChoice 'Messdauer pro Ziel in Minuten' ([string]([Math]::Round($Duration / 60.0, 1))))
        $seconds = [int][Math]::Max(10, [Math]::Round($minutes * 60))
        $withAnon = $Anonymize -or (Read-PPYesNo 'Zusaetzlich anonymisierte Fassung speichern (zum Posten in Foren)?' $true)
    } else {
        $sel = @{ Targets = @($Target | ForEach-Object { @{ Ip = $_; Port = $Port } }); Process = $null; Game = $null; Candidates = @() }
        $useRef = [bool]$Reference
        $seconds = $Duration
        $withAnon = [bool]$Anonymize
    }
    $targets = @($sel.Targets)
    if ($useRef -and -not ($targets | Where-Object { $_.Ip -eq $script:ReferenceTarget })) {
        $targets += @{ Ip = $script:ReferenceTarget; Port = 0; Role = 'reference' }
    }

    $total = [TimeSpan]::FromSeconds($seconds * $targets.Count)
    Write-Host ''
    Write-Host ("Messe {0} Ziel(e) nacheinander, je {1:N1} Min. (gesamt ca. {2:hh\:mm\:ss}). Mit Q vorzeitig beenden." -f $targets.Count, ($seconds / 60.0), $total) -ForegroundColor Cyan
    $traces = @()
    foreach ($t in $targets) {
        $role = if ($t.ContainsKey('Role')) { $t.Role } else { 'game' }
        Write-Host "-> $($t.Ip)$(if ($t.Port) { ':' + $t.Port })$(if ($role -eq 'reference') { ' (Vergleichsziel)' })"
        $procName = if ($sel.Process -and $role -eq 'game') { $sel.Process.Name } else { $null }
        $game = if ($role -eq 'game') { $sel.Game } else { $null }
        $tr = Measure-PPTarget -TargetIp $t.Ip -TargetPort $t.Port -Seconds $seconds -Interval $IntervalMs -Role $role `
            -Game $game -ProcessName $procName -DoLookup $doLookup -Data $data -Hops $MaxHops
        Write-Host (Format-PPReport $tr)
        Write-Host ''
        $traces += $tr
    }

    $dir = if ($OutDir) { $OutDir } else { Join-Path ([Environment]::GetFolderPath('MyDocuments')) $cfg.name }
    $files = Save-PPResults $traces $dir $withAnon
    Write-Host 'Gespeichert:' -ForegroundColor Green
    foreach ($f in $files) { Write-Host "  $f" }
    Write-Host ''
    Write-Host "Auswerten: Oeffne $($cfg.analyzerUrl) und waehle dort die .json-Datei." -ForegroundColor Cyan
    Write-Host 'Die Datei wird dabei nur in deinem Browser gelesen, nicht hochgeladen.'

    # Unbekanntes Programm mit eindeutiger Spielverbindung -> Vorschlag fuer die Spieleliste.
    if ($sel.Process -and -not $sel.Game -and (Test-PPClearCandidate $sel.Candidates)) {
        $suggestion = New-PPGameSuggestion $sel.Process.Name $sel.Candidates[0] $data
        $sf = Join-Path $dir "spiel-vorschlag-$($suggestion.id).json"
        Save-PPText $sf ($suggestion | ConvertTo-Json -Depth 6)
        Write-Host ''
        Write-Host "$($sel.Process.Name) ist noch nicht in unserer Spieleliste." -ForegroundColor Cyan
        Write-Host "Ein Vorschlag liegt hier: $sf"
        Write-Host "Wenn du magst, ergaenze Namen und Region und melde ihn hier: $($cfg.issueGameUrl)"
        Write-Host '(Nichts davon wird automatisch gesendet.)'
    }
}

# Hauptprogramm nur starten, wenn das Skript ausgefuehrt (nicht nur geladen) wird.
if ($MyInvocation.InvocationName -ne '.') {
    Invoke-PPMain
}
