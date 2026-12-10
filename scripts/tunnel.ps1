# Temporary external access through a free Cloudflare quick tunnel (https://<random>.trycloudflare.com).
# Visitors see the CyberEarth sign-in page and use the dashboard username and password.
# No Cloudflare account, domain, card or port forwarding.
#
#   .\scripts\tunnel.ps1 start     open the link (checks first that sign-in is enforced)
#   .\scripts\tunnel.ps1 url       show the current link
#   .\scripts\tunnel.ps1 status    container state and recent log lines
#   .\scripts\tunnel.ps1 stop      close the link for everyone
param([Parameter(Position = 0)][ValidateSet('start', 'stop', 'url', 'status')][string]$Action = 'status')
. "$PSScriptRoot\_common.ps1"

function Get-TunnelUrl {
    $logs = Invoke-Docker compose --project-directory $ProjectRoot --profile tunnel logs tunnel
    $m = [regex]::Matches(($logs -join "`n"), 'https://[a-z0-9-]+\.trycloudflare\.com')
    if ($m.Count) { $m[$m.Count - 1].Value }
}

function Get-Status([string]$Url, [hashtable]$Headers = @{}) {
    $req = [Net.HttpWebRequest]::Create($Url); $req.AllowAutoRedirect = $false; $req.Timeout = 15000
    if ($Headers.Accept) { $req.Accept = $Headers.Accept }
    try { $r = $req.GetResponse() } catch [Net.WebException] { $r = $_.Exception.Response; if (-not $r) { return 0 } }
    $code = [int]$r.StatusCode; $r.Close(); $code
}

# Refuse to publish anything unless the sign-in gate is really closed.
function Assert-SignInEnforced {
    if (-not (Get-EnvValue 'DASHBOARD_USER') -or -not (Get-EnvValue 'DASHBOARD_PASSWORD_HASH')) {
        throw 'No dashboard account yet. Run .\scripts\set-dashboard-password.ps1 first.'
    }
    $base = 'http://localhost:8080'
    $checks = [ordered]@{
        'dashboard page redirects to sign-in' = @{ Url = "$base/"; Expect = 302; Headers = @{ Accept = 'text/html' } }
        'API refuses without a session'       = @{ Url = "$base/api/stats"; Expect = 401 }
        'live updates refuse without a session' = @{ Url = "$base/socket.io/?EIO=4&transport=polling"; Expect = 403 }
        'sign-in page is reachable'           = @{ Url = "$base/login"; Expect = 200 }
    }
    foreach ($name in $checks.Keys) {
        $c = $checks[$name]; $h = if ($c.Headers) { $c.Headers } else { @{} }; $got = Get-Status $c.Url $h
        if ($got -ne $c.Expect) { throw "Not starting the tunnel: $name failed (expected $($c.Expect), got $got). Is CyberEarth up to date and running?" }
        Write-Host "  ok  $name"
    }
}

switch ($Action) {
    'start' {
        Write-Host 'Checking that sign-in is enforced...'
        Assert-SignInEnforced
        Invoke-Compose --profile tunnel up -d --force-recreate tunnel | Out-Null
        Set-EnvValue 'ENABLE_TUNNEL' 'true'     # start.ps1 brings it back after a reboot (with a new link)
        $deadline = (Get-Date).AddSeconds(60)
        do { Start-Sleep -Seconds 3; $url = Get-TunnelUrl } until ($url -or (Get-Date) -gt $deadline)
        if (-not $url) { Invoke-Compose --profile tunnel logs --tail 20 tunnel; throw 'The tunnel did not report a link; see the log above.' }
        Write-Host "`nClient link: $url" -ForegroundColor Green
        Write-Host 'It can take up to a minute before the link answers.'
        Write-Host 'The link changes whenever the tunnel is recreated (stop/start, Docker or Windows restart).'
    }
    'stop' {
        Invoke-Compose --profile tunnel rm -sf tunnel | Out-Null
        Set-EnvValue 'ENABLE_TUNNEL' 'false'
        Write-Host 'Tunnel stopped: the external link no longer works.' -ForegroundColor Yellow
    }
    'url' {
        $url = Get-TunnelUrl
        if ($url) { $url } else { Write-Host 'No tunnel link (is the tunnel running?)' }
    }
    'status' {
        Invoke-Compose --profile tunnel ps tunnel
        Invoke-Compose --profile tunnel logs --tail 8 tunnel
    }
}
