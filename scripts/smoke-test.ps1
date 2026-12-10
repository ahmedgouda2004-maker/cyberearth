# End-to-end check of a running CyberEarth through the gateway (default http://localhost:8080).
# 1) Without signing in, everything private must be closed.
# 2) With the local ADMIN_TOKEN (scripts only; stripped on Wi-Fi/tunnel entrances) the data must work.
# Reads only from the local API: no calls to the threat-intel feeds, no quota used.
param([string]$Base = 'http://localhost:8080')
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\_common.ps1"
$ErrorActionPreference = 'Stop'
$script:fail = 0
$token = Get-EnvValue 'ADMIN_TOKEN'
$H = if ($token) { @{ Authorization = "Bearer $token" } } else { @{} }

function T([string]$Name, [scriptblock]$Test) {
    try { $r = & $Test; Write-Host ("PASS  {0,-34} {1}" -f $Name, $r) -ForegroundColor Green }
    catch { $script:fail++; Write-Host ("FAIL  {0,-34} {1}" -f $Name, $_.Exception.Message) -ForegroundColor Red }
}
function Code([string]$Url, [hashtable]$Headers = @{}, [string]$Method = 'GET') {
    try { $r = Invoke-WebRequest $Url -Method $Method -UseBasicParsing -MaximumRedirection 0 -Headers $Headers -TimeoutSec 20; [int]$r.StatusCode }
    catch { if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 } }
}
function Expect([string]$Url, [int[]]$Want, [hashtable]$Headers = @{}, [string]$Method = 'GET') {
    $c = Code $Url $Headers $Method; if ($c -notin $Want) { throw "got HTTP $c" }; "HTTP $c"
}

$deadline = (Get-Date).AddMinutes(2)
while ((Get-Date) -lt $deadline) { if ((Code "$Base/healthz") -eq 200) { break }; Start-Sleep -Seconds 3 }

Write-Host "`n-- without signing in --" -ForegroundColor Cyan
T 'sign-in page is public'            { $r = Invoke-WebRequest "$Base/login" -UseBasicParsing; if ($r.Content -notmatch 'CyberEarth') { throw 'unexpected page' }; "HTTP $($r.StatusCode)" }
T 'dashboard -> redirect to sign-in'  { $req = [Net.HttpWebRequest]::Create("$Base/"); $req.AllowAutoRedirect = $false; $req.Accept = 'text/html'; try { $r = $req.GetResponse() } catch [Net.WebException] { $r = $_.Exception.Response }; $code = [int]$r.StatusCode; $loc = $r.Headers['Location']; $r.Close(); if ($code -ne 302 -or $loc -notmatch '^/login') { throw "got $code $loc" }; "302 -> $loc" }
T 'globe textures closed'             { Expect "$Base/globe/earth-night.jpg" 302, 401 }
T 'API stats closed'                  { Expect "$Base/api/stats?window=24h" 401 }
T 'API events closed'                 { Expect "$Base/api/events?limit=5" 401 }
T 'API event detail closed'           { Expect "$Base/api/events/1" 401 }
T 'API points / arcs / vulns closed'  { foreach ($p in 'points', 'arcs', 'vulns', 'feeds') { Expect "$Base/api/$p" 401 | Out-Null }; 'all 401' }
T 'live updates (polling) refused'    { Expect "$Base/socket.io/?EIO=4&transport=polling" 403, 400 }
T 'health shows up/down only'         { $h = Invoke-RestMethod "$Base/api/health"; if ($h.PSObject.Properties.Name -ne 'ok') { throw "leaks: $($h.PSObject.Properties.Name -join ',')" }; 'only "ok"' }
T 'session endpoint says signed out'  { Expect "$Base/api/auth/session" 401 }
T 'admin closed without token'        { Expect "$Base/api/admin/system" 401, 403, 404 }
T 'forged session cookie refused'     { Expect "$Base/api/stats" 401 @{ Cookie = 'ce_session=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' } }
T 'login without CSRF header refused' { try { Invoke-WebRequest "$Base/api/auth/login" -Method Post -ContentType 'application/json' -Body '{"username":"x","password":"y"}' -UseBasicParsing | Out-Null; throw 'accepted' } catch { $c = [int]$_.Exception.Response.StatusCode; if ($c -ne 403) { throw "got HTTP $c" }; 'HTTP 403' } }
T 'internal ports closed on host'     { if (Get-NetTCPConnection -LocalPort 3000, 4000 -State Listen -ErrorAction SilentlyContinue) { throw 'something listens on 3000/4000' }; 'nothing on 3000/4000' }

if (-not $token) { Write-Host "`nNo ADMIN_TOKEN: skipping data checks (run .\scripts\set-admin-token.ps1)" -ForegroundColor Yellow }
else {
    Write-Host "`n-- data (local admin token) --" -ForegroundColor Cyan
    T 'health (full)'          { $h = Invoke-RestMethod "$Base/api/health" -Headers $H; "geo city=$($h.geo.city) asn=$($h.geo.asn), last feed $($h.lastFeedSuccess)" }
    T 'stats 24h'              { $s = Invoke-RestMethod "$Base/api/stats?window=24h" -Headers $H; if ($s.total -lt 1) { throw 'no events' }; "total=$($s.total) " + (($s.byType | ForEach-Object { "$($_.key)=$($_.n)" }) -join ' ') }
    T 'stats 7d'               { "total=" + (Invoke-RestMethod "$Base/api/stats?window=7d" -Headers $H).total }
    T 'events + detail'        { $e = Invoke-RestMethod "$Base/api/events?limit=5" -Headers $H; $d = Invoke-RestMethod "$Base/api/events/$($e[0].id)" -Headers $H; "#$($d.id) $($d.threat_type) via $($d.source_feed)" }
    T 'map points'             { "$((Invoke-RestMethod "$Base/api/points?window=24h" -Headers $H).Count) points" }
    T 'attack arcs'            { "$((Invoke-RestMethod "$Base/api/arcs" -Headers $H).Count) arcs" }
    T 'KEV ticker'             { "$((Invoke-RestMethod "$Base/api/vulns" -Headers $H).Count) vulnerabilities" }
    T 'filters type/feed/country' { $a = (Invoke-RestMethod "$Base/api/stats?window=24h&type=botnet_c2" -Headers $H); if (@($a.byType).Count -gt 1) { throw 'type filter ignored' }; "botnet_c2=$($a.total) urlhaus=$((Invoke-RestMethod "$Base/api/stats?window=24h&feed=urlhaus" -Headers $H).total) CN=$((Invoke-RestMethod "$Base/api/stats?window=24h&country=CN" -Headers $H).total)" }
    T 'feeds healthy'          { $f = @((Invoke-RestMethod "$Base/api/feeds" -Headers $H) | ForEach-Object { $_ }); $bad = $f | Where-Object { $_.consecutive_failures -gt 0 }; if ($bad) { throw "failing: $($bad.id -join ', ')" }; "$($f.Count) feeds, none failing" }
}

Write-Host ''
if ($script:fail) { Write-Host "$script:fail check(s) failed" -ForegroundColor Red; exit 1 } else { Write-Host 'All checks passed' -ForegroundColor Green }
