# Health, CPU / RAM per container, storage, and feed status. Never prints credentials.
. "$PSScriptRoot\_common.ps1"
$ErrorActionPreference = 'Continue'   # a diagnostic: report problems, don't stop on them

Write-Host "`n== Containers ==" -ForegroundColor Cyan
Invoke-Compose ps --format 'table {{.Service}}\t{{.Status}}'

Write-Host "`n== CPU / RAM (now) ==" -ForegroundColor Cyan
docker stats --no-stream --format 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}' `
    $(docker ps --filter 'label=com.docker.compose.project=cyberearth' -q)

Write-Host "`n== Storage ==" -ForegroundColor Cyan
docker volume ls --filter 'label=com.docker.compose.project=cyberearth' --format '{{.Name}}' | ForEach-Object {
    $size = docker run --rm --entrypoint du -v "${_}:/v:ro" caddy:2 -sh /v 2>$null
    "{0,-28} {1}" -f $_, ($size -split '\s+')[0]
}
$backups = Join-Path $ProjectRoot 'backups'
if (Test-Path $backups) {
    $b = Get-ChildItem $backups -Filter 'cyberearth-*.db'
    "{0,-28} {1:N1} MB in {2} files (newest: {3})" -f 'backups folder', (($b | Measure-Object Length -Sum).Sum / 1MB), $b.Count, ($b | Sort-Object Name | Select-Object -Last 1).Name
}
$disk = Get-PSDrive ($ProjectRoot.Substring(0, 1))
"{0,-28} {1:N1} GB free" -f "drive $($disk.Name):", ($disk.Free / 1GB)

Write-Host "`n== Health ==" -ForegroundColor Cyan
# API calls use the local ADMIN_TOKEN (the API needs a session or that token).
$token = Get-EnvValue 'ADMIN_TOKEN'
$auth = if ($token) { @{ Authorization = "Bearer $token" } } else { @{} }
try { Invoke-RestMethod http://localhost:8080/api/health -Headers $auth | ConvertTo-Json -Compress } catch { "API not reachable: $($_.Exception.Message)" }

Write-Host "`n== Feeds ==" -ForegroundColor Cyan
try {
    (Invoke-RestMethod http://localhost:8080/api/feeds -Headers $auth) | ForEach-Object { $_ } |
        Select-Object id, intervalMinutes, last_success_at, events_last_run, consecutive_failures, last_error |
        Format-Table -AutoSize | Out-String -Width 200
} catch { "Feed status not available (run .\scripts\set-admin-token.ps1)" }

if ($token) {
    Write-Host "== Backend internals ==" -ForegroundColor Cyan
    try {
        $s = Invoke-RestMethod http://localhost:8080/api/admin/system -Headers @{ Authorization = "Bearer $token" }
        "uptime {0:N1} h, memory {1} MB, events stored {2}, database {3:N1} MB" -f ($s.uptimeSeconds / 3600), $s.memoryMB.rss, $s.events.events, ($s.storage.databaseBytes / 1MB)
    } catch { "admin endpoint not reachable" }
}
