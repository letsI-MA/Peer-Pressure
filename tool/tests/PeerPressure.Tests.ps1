# Tests fuer die reinen Hilfsfunktionen des Mess-Tools (ohne Netzwerkzugriff).
# Ausfuehren:  Invoke-Pester .\tool\tests
# Geschrieben fuer Pester 3.4 (in Windows enthalten) – laeuft auch mit neueren Versionen.

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $here '..\PeerPressure.ps1')

function New-TestConn([string]$Ip, [int]$Port, [int]$AgeMinutes = 0, [int]$LocalPort = 50000) {
    [pscustomobject]@{ RemoteAddress = $Ip; RemotePort = $Port; LocalPort = $LocalPort; CreationTime = (Get-Date).AddMinutes(-$AgeMinutes) }
}

$testData = @{
    Games    = @(
        [pscustomobject]@{
            id = 'testgame'; name = 'Testspiel'; processes = @('TestGame.exe')
            connections = @([pscustomobject]@{ protocol = 'TCP'; ports = 'ca. 55000+' })
            servers = @([pscustomobject]@{ region = 'EU'; ips = @('80.239.145.96'); ranges = @() })
        }
    )
    Networks = @(
        [pscustomobject]@{ id = 'telekom'; name = 'Deutsche Telekom'; type = 'isp'; asn = @(3320); rdns = @('dtag.de', 't-ipconnect.de') }
        [pscustomobject]@{ id = 'cloudflare'; name = 'Cloudflare'; type = 'cdn'; asn = @(13335); ranges = @('104.16.0.0/13') }
    )
}

Describe 'Get-PPIpClass' {
    It 'erkennt private Adressen' {
        Get-PPIpClass '192.168.178.1' | Should Be 'private'
        Get-PPIpClass '10.1.2.3' | Should Be 'private'
        Get-PPIpClass '172.20.0.1' | Should Be 'private'
        Get-PPIpClass 'fd00::1' | Should Be 'private'
    }
    It 'erkennt CGNAT, Loopback und Link-Local' {
        Get-PPIpClass '100.64.1.1' | Should Be 'cgnat'
        Get-PPIpClass '127.0.0.1' | Should Be 'loopback'
        Get-PPIpClass '::1' | Should Be 'loopback'
        Get-PPIpClass '169.254.3.4' | Should Be 'linklocal'
        Get-PPIpClass 'fe80::1' | Should Be 'linklocal'
    }
    It 'erkennt oeffentliche und ungueltige Adressen' {
        Get-PPIpClass '1.1.1.1' | Should Be 'public'
        Get-PPIpClass '172.32.0.1' | Should Be 'public'
        Get-PPIpClass '2a01:4f8::1' | Should Be 'public'
        Get-PPIpClass 'kein.host' | Should Be 'invalid'
    }
}

Describe 'Get-PPIpClass (Multicast)' {
    It 'erkennt Multicast und Broadcast' {
        Get-PPIpClass '239.255.255.250' | Should Be 'multicast'
        Get-PPIpClass '224.0.0.251' | Should Be 'multicast'
        Get-PPIpClass '255.255.255.255' | Should Be 'multicast'
        Get-PPIpClass 'ff02::fb' | Should Be 'multicast'
    }
}

# --- Hilfen fuer synthetische pcapng-Dateien -------------------------------------
function New-TestBlock([uint32]$Type, [byte[]]$Body) {
    $pad = (4 - ($Body.Length % 4)) % 4
    $len = [uint32](12 + $Body.Length + $pad)
    $ms = New-Object IO.MemoryStream
    $w = New-Object IO.BinaryWriter $ms
    $w.Write($Type); $w.Write($len); $w.Write($Body); $w.Write((New-Object byte[] $pad)); $w.Write($len)
    $w.Flush(); return $ms.ToArray()
}
function New-TestPcapng([int[]]$LinkTypes, $Frames) {
    # $Frames: Liste von @{ If = 0; Bytes = [byte[]] }
    $out = New-Object Collections.Generic.List[byte]
    $shb = [byte[]](@(0x4D, 0x3C, 0x2B, 0x1A, 1, 0, 0, 0) + @(0xFF) * 8)
    $out.AddRange([byte[]](New-TestBlock 0x0A0D0D0A $shb))
    foreach ($lt in $LinkTypes) {
        $out.AddRange([byte[]](New-TestBlock 1 ([byte[]](@([byte]($lt -band 0xFF), [byte]($lt -shr 8), 0, 0) + @(0, 0, 0, 0)))))
    }
    foreach ($f in $Frames) {
        $hdr = New-Object IO.MemoryStream
        $w = New-Object IO.BinaryWriter $hdr
        $w.Write([uint32]$f.If); $w.Write([uint32]0); $w.Write([uint32]0); $w.Write([uint32]$f.Bytes.Length); $w.Write([uint32]$f.Bytes.Length); $w.Write([byte[]]$f.Bytes); $w.Flush()
        $out.AddRange([byte[]](New-TestBlock 6 $hdr.ToArray()))
    }
    return , $out.ToArray()
}
function New-TestIPv4Udp([byte[]]$Src, [byte[]]$Dst, [int]$SPort, [int]$DPort, [int]$Proto = 17) {
    $ip = [byte[]](@(0x45, 0, 0, 28, 0, 0, 0, 0, 64, $Proto, 0, 0) + $Src + $Dst)
    $udp = [byte[]]@([byte]($SPort -shr 8), [byte]($SPort -band 0xFF), [byte]($DPort -shr 8), [byte]($DPort -band 0xFF), 0, 8, 0, 0)
    return , [byte[]]($ip + $udp)
}
function New-TestEthernet([byte[]]$Payload, [int]$EtherType = 0x0800, [switch]$Vlan) {
    $mac = [byte[]](@(0) * 12)
    $tag = if ($Vlan) { [byte[]]@(0x81, 0x00, 0x00, 0x05) } else { [byte[]]@() }
    return , [byte[]]($mac + $tag + @([byte]($EtherType -shr 8), [byte]($EtherType -band 0xFF)) + $Payload)
}

Describe 'Read-PPPcapng' {
    $me = [byte[]]@(192, 168, 178, 20)
    $srv = [byte[]]@(80, 239, 145, 96)
    $v6me = [System.Net.IPAddress]::Parse('2003:c3:2f1a:3c00::1').GetAddressBytes()
    $v6srv = [System.Net.IPAddress]::Parse('2a01:4f8::7').GetAddressBytes()
    $v6 = [byte[]](@(0x60, 0, 0, 0, 0, 8, 17, 64) + $v6me + $v6srv + @(0xC3, 0x50, 0x0D, 0x05, 0, 8, 0, 0))
    $frames = @(
        @{ If = 0; Bytes = (New-TestEthernet (New-TestIPv4Udp $me $srv 50000 55022)) }
        @{ If = 0; Bytes = (New-TestEthernet (New-TestIPv4Udp $srv $me 55022 50000) -Vlan) }
        @{ If = 0; Bytes = (New-TestEthernet (New-TestIPv4Udp $me $srv 50000 443 6)) }   # TCP -> ignoriert
        @{ If = 0; Bytes = (New-TestEthernet $v6 0x86DD) }
        @{ If = 1; Bytes = (New-TestIPv4Udp $srv $me 55022 50000) }                       # reines IP
    )
    $bytes = New-TestPcapng @(1, 101) $frames

    It 'liest UDP-Pakete aus Ethernet (mit/ohne VLAN), IPv6 und reinem IP' {
        $p = Read-PPPcapng $bytes
        $p.Count | Should Be 4
        $p[0].Src | Should Be '192.168.178.20'
        $p[0].Dst | Should Be '80.239.145.96'
        $p[0].DstPort | Should Be 55022
        $p[1].SrcPort | Should Be 55022
        $p[2].Dst | Should Be '2a01:4f8::7'
        $p[2].DstPort | Should Be 3333
        $p[3].Src | Should Be '80.239.145.96'
    }
    It 'zaehlt Pakete pro Gegenstelle und Richtung' {
        $peers = Get-PPUdpPeers (Read-PPPcapng $bytes) @(50000)
        $peers.Count | Should Be 2
        $peers[0].Ip | Should Be '80.239.145.96'
        $peers[0].Out | Should Be 1
        $peers[0].In | Should Be 2
    }
    It 'bricht bei kaputten Daten nicht ab' {
        (Read-PPPcapng ([byte[]]@(1, 2, 3))).Count | Should Be 0
        (Read-PPPcapng ([byte[]]$bytes[0..100])).Count | Should Be 0
    }
}

Describe 'Get-PPUdpPeers' {
    It 'ignoriert Multicast und fremde Ports' {
        $pk = @(
            [pscustomobject]@{ Src = '192.168.178.20'; Dst = '239.255.255.250'; SrcPort = 50000; DstPort = 1900 }
            [pscustomobject]@{ Src = '192.168.178.20'; Dst = '1.2.3.4'; SrcPort = 40000; DstPort = 9999 }
        )
        (Get-PPUdpPeers $pk @(50000)).Count | Should Be 0
    }
}

Describe 'Get-PPUdpCandidates' {
    $game = [pscustomobject]@{ id = 'udpgame'; name = 'UDP-Spiel'; connections = @([pscustomobject]@{ protocol = 'UDP'; ports = '7000-7999' }); servers = @() }
    $peers = @(
        [pscustomobject]@{ Ip = '104.21.66.83'; Port = 443; In = 40; Out = 30 }
        [pscustomobject]@{ Ip = '1.1.1.1'; Port = 53; In = 5; Out = 5 }
        [pscustomobject]@{ Ip = '80.239.145.96'; Port = 7100; In = 450; Out = 440 }
        [pscustomobject]@{ Ip = '5.6.7.8'; Port = 30000; In = 0; Out = 3 }
    )
    It 'setzt den dauerhaften Datenstrom zum Spielport nach oben' {
        $c = Get-PPUdpCandidates -Peers $peers -Seconds 15 -Game $game -Data $testData
        $c[0].Ip | Should Be '80.239.145.96'
        $c[0].Protocol | Should Be 'UDP'
        ($c[0].Reasons -join ';') | Should Match 'passt zu UDP-Spiel'
        ($c[0].Reasons -join ';') | Should Match 'dauerhafter Datenstrom'
        Test-PPClearCandidate $c | Should Be $true
    }
    It 'stuft Systemdienste, Web-Ports und Einbahn-Verkehr ab' {
        $c = Get-PPUdpCandidates -Peers $peers -Seconds 15 -Data $testData
        (($c | Where-Object { $_.Port -eq 53 }).Reasons -join ';') | Should Match 'Systemdienst'
        (($c | Where-Object { $_.Port -eq 443 }).Reasons -join ';') | Should Match 'Web-Port'
        (($c | Where-Object { $_.Port -eq 30000 }).Reasons -join ';') | Should Match 'nur in eine Richtung'
    }
}

Describe 'ConvertTo-PPTargets' {
    $cands = @(
        [pscustomobject]@{ Ip = '80.239.145.96'; Port = 7100; Protocol = 'UDP' }
        [pscustomobject]@{ Ip = '5.6.7.8'; Port = 30000; Protocol = 'UDP' }
    )
    It 'uebernimmt Auswahl samt Protokoll' {
        $t = ConvertTo-PPTargets $cands '1, 2'
        $t.Count | Should Be 2
        $t[1].Ip | Should Be '5.6.7.8'
        $t[1].Protocol | Should Be 'UDP'
    }
    It 'nimmt bei ungueltiger Eingabe den besten Kandidaten' {
        $t = ConvertTo-PPTargets $cands 'x'
        $t.Count | Should Be 1
        $t[0].Ip | Should Be '80.239.145.96'
    }
}

Describe 'Test-PPIpInCidr' {
    It 'prueft IPv4-Netze' {
        Test-PPIpInCidr '104.21.66.83' '104.16.0.0/13' | Should Be $true
        Test-PPIpInCidr '104.24.0.1' '104.16.0.0/13' | Should Be $false
        Test-PPIpInCidr '80.239.145.96' '80.239.145.96/32' | Should Be $true
    }
    It 'prueft IPv6-Netze und mischt keine Familien' {
        Test-PPIpInCidr '2606:4700:20::1' '2606:4700::/32' | Should Be $true
        Test-PPIpInCidr '2a01::1' '2606:4700::/32' | Should Be $false
        Test-PPIpInCidr '1.1.1.1' '2606:4700::/32' | Should Be $false
    }
}

Describe 'Get-PPMaskedIp' {
    It 'maskiert den letzten Teil' {
        Get-PPMaskedIp '62.155.243.55' | Should Be '62.155.243.x'
        Get-PPMaskedIp '2a01:4f8:1:2::5' | Should Be '2a01:4f8:1::x'
    }
}

Describe 'ConvertTo-PPPortRanges' {
    It 'versteht Einzelports, Bereiche und "N+"' {
        $r = ConvertTo-PPPortRanges '3074, 27015-27030, ca. 55000+'
        $r.Count | Should Be 3
        Test-PPPortInRanges 3074 $r | Should Be $true
        Test-PPPortInRanges 27020 $r | Should Be $true
        Test-PPPortInRanges 60000 $r | Should Be $true
        Test-PPPortInRanges 443 $r | Should Be $false
    }
    It 'liefert bei leerer Angabe keine Bereiche' {
        (ConvertTo-PPPortRanges '').Count | Should Be 0
    }
}

Describe 'Find-PPNetwork / Find-PPGameByProcess' {
    It 'findet Netze per AS, Hostname und Bereich' {
        (Find-PPNetwork $testData '62.155.245.8' 3320).id | Should Be 'telekom'
        (Find-PPNetwork $testData '62.155.245.8' $null 'p3e9bf508.dip0.t-ipconnect.de').id | Should Be 'telekom'
        (Find-PPNetwork $testData '104.21.66.83').id | Should Be 'cloudflare'
        Find-PPNetwork $testData '8.8.8.8' | Should Be $null
    }
    It 'findet Spiele unabhaengig von Gross-/Kleinschreibung und .exe' {
        (Find-PPGameByProcess $testData 'testgame').id | Should Be 'testgame'
        Find-PPGameByProcess $testData 'firefox' | Should Be $null
    }
}

Describe 'Get-PPCandidates' {
    $game = $testData.Games[0]
    $conns = @(
        New-TestConn '104.21.66.83' 443 30
        New-TestConn '80.239.145.96' 55022 120 50001
        New-TestConn '80.239.145.96' 55023 120 50002
        New-TestConn '52.1.2.3' 443 0
    )
    It 'setzt die Spielverbindung nach oben' {
        $c = Get-PPCandidates -Connections $conns -Data $testData -Game $game
        $c[0].Ip | Should Be '80.239.145.96'
        $c[0].Port | Should Be 55022
        ($c[0].Reasons -join ';') | Should Match 'passt zu Testspiel'
        ($c[0].Reasons -join ';') | Should Match 'bekannte Server-Adresse'
    }
    It 'stuft Web-Ports und CDN-Netze ab' {
        $c = Get-PPCandidates -Connections $conns -Data $testData -Game $game
        $cdn = $c | Where-Object { $_.Ip -eq '104.21.66.83' }
        $cdn.Score | Should BeLessThan 0
        ($cdn.Reasons -join ';') | Should Match 'CDN-Netz'
    }
    It 'funktioniert auch ohne Spieldaten (unbekanntes Spiel)' {
        $c = Get-PPCandidates -Connections $conns -Data @{ Games = @(); Networks = @() }
        $c[0].Ip | Should Be '80.239.145.96'
        ($c[0].Reasons -join ';') | Should Match 'ungewoehnlicher Port'
        Test-PPClearCandidate $c | Should Be $true
    }
    It 'beruecksichtigt die Beobachtung' {
        $obs = @{ Samples = 10; Presence = @{ '80.239.145.96|55022|50001' = 10; '52.1.2.3|443|50000' = 2 } }
        $c = Get-PPCandidates -Connections $conns -Data $testData -Observation $obs
        (($c | Where-Object { $_.Ip -eq '80.239.145.96' }).Reasons -join ';') | Should Match 'durchgehend'
        (($c | Where-Object { $_.Ip -eq '52.1.2.3' }).Reasons -join ';') | Should Match 'nur kurz'
    }
}

Describe 'Test-PPClearCandidate' {
    It 'verlangt einen deutlichen Vorsprung' {
        Test-PPClearCandidate @([pscustomobject]@{ Score = 60 }, [pscustomobject]@{ Score = 50 }) | Should Be $false
        Test-PPClearCandidate @([pscustomobject]@{ Score = 60 }, [pscustomobject]@{ Score = 0 }) | Should Be $true
        Test-PPClearCandidate @([pscustomobject]@{ Score = 20 }) | Should Be $false
    }
}

Describe 'Get-PPCymruName' {
    It 'baut die Abfragenamen fuer IPv4 und IPv6' {
        Get-PPCymruName '1.2.3.4' | Should Be '4.3.2.1.origin.asn.cymru.com'
        Get-PPCymruName '2001:db8::1' | Should Be '1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.origin6.asn.cymru.com'
    }
}

Describe 'Resolve-PPNetInfo' {
    It 'schlaegt private Adressen nie nach' {
        Resolve-PPNetInfo '192.168.178.1' | Should Be $null
        Resolve-PPNetInfo '100.64.0.1' | Should Be $null
    }
}

Describe 'Get-PPStats' {
    It 'berechnet Verlust und Laufzeiten' {
        $s = Get-PPStats 4 @(10.0, 20.0, 30.0) 30.0
        $s.recv | Should Be 3
        $s.lossPct | Should Be 25
        $s.best | Should Be 10
        $s.avg | Should Be 20
        $s.worst | Should Be 30
        $s.stdev | Should Be 8.2
    }
    It 'liefert ohne Antworten leere Werte' {
        $s = Get-PPStats 5 @() $null
        $s.lossPct | Should Be 100
        $s.avg | Should Be $null
    }
}

Describe 'Ausgabe' {
    $trace = [ordered]@{
        format = 'peerpressure-trace'; version = 1; startedAt = '2026-12-04T12:00:00+01:00'; anonymized = $false
        target = [ordered]@{ ip = '80.239.145.96'; host = $null; port = 55022; protocol = 'TCP'; gameId = 'testgame'; process = 'TestGame.exe'; role = 'game' }
        hops   = @(
            [ordered]@{ hop = 1; ip = '192.168.178.1'; host = 'fritz.box'; asn = $null; sent = 10; recv = 10; lossPct = 0; last = 1; best = 1; avg = 1; worst = 2; stdev = 0.3 }
            [ordered]@{ hop = 2; ip = '62.155.245.8'; host = 'p3e9bf508.dip0.t-ipconnect.de'; asn = 3320; sent = 10; recv = 10; lossPct = 0; last = 5; best = 4; avg = 5; worst = 7; stdev = 1 }
            [ordered]@{ hop = 3; ip = $null; host = $null; asn = $null; sent = 10; recv = 0; lossPct = 100; last = $null; best = $null; avg = $null; worst = $null; stdev = $null }
            [ordered]@{ hop = 4; ip = '62.154.3.38'; host = 'f-ed11-i.F.DE.NET.DTAG.DE'; asn = 3320; sent = 10; recv = 10; lossPct = 0; last = 12; best = 11; avg = 12; worst = 13; stdev = 0.5 }
            [ordered]@{ hop = 5; ip = '80.239.145.96'; host = $null; asn = 1299; sent = 10; recv = 10; lossPct = 0; last = 10; best = 10; avg = 10; worst = 11; stdev = 0.3 }
        )
        tcp    = $null
    }
    It 'anonymisiert Heimnetz und die ersten Provider-Hops' {
        $a = ConvertTo-PPAnonymous $trace
        $a.anonymized | Should Be $true
        $a.target.process | Should Be $null
        $a.hops[0].ip | Should Be $null
        $a.hops[0].host | Should Be $null
        $a.hops[0].redacted | Should Be 'private'
        $a.hops[1].ip | Should Be '62.155.245.x'
        $a.hops[1].host | Should Be $null
        $a.hops[2].ip | Should Be $null
        $a.hops[3].ip | Should Be '62.154.3.x'
        $a.hops[4].ip | Should Be '80.239.145.96'
        $trace.hops[0].ip | Should Be '192.168.178.1'
    }
    It 'schreibt einen Text-Report im mtr-Format' {
        $txt = Format-PPReport $trace
        $txt | Should Match 'HOST: PeerPressure'
        $txt | Should Match '2\. AS3320 +p3e9bf508\.dip0\.t-ipconnect\.de \(62\.155\.245\.8\)'
        $txt | Should Match '3\. AS\?\?\? +\?\?\?'
    }
    It 'schreibt bei mehreren Zielen eine Sammeldatei' {
        (ConvertTo-PPJson @($trace) | ConvertFrom-Json).format | Should Be 'peerpressure-trace'
        $b = ConvertTo-PPJson @($trace, $trace) | ConvertFrom-Json
        $b.format | Should Be 'peerpressure-batch'
        $b.traces.Count | Should Be 2
    }
    It 'macht einen Spiele-Vorschlag ohne persoenliche Daten' {
        $cand = [pscustomobject]@{ Ip = '80.239.145.96'; Port = 55022; Network = $null }
        $s = New-PPGameSuggestion 'Neues_Spiel' $cand $testData
        $s.id | Should Be 'neues-spiel'
        $s.processes[0] | Should Be 'Neues_Spiel.exe'
        $s.connections[0].ports | Should Be '55022'
    }
}
