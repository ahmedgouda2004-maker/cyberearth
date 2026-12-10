# Signs everyone out of the CyberEarth dashboard right away (open dashboards return to the sign-in page
# within a minute). The password stays the same; to lock someone out for good, also change it with
# .\scripts\set-dashboard-password.ps1 or stop the external link with .\scripts\tunnel.ps1 stop.
. "$PSScriptRoot\_common.ps1"

$token = Get-EnvValue 'ADMIN_TOKEN'
if (-not $token) { throw 'ADMIN_TOKEN is not set. Run .\scripts\set-admin-token.ps1 first.' }
$r = Invoke-RestMethod -Method Post http://localhost:8080/api/admin/sessions/revoke -Headers @{ Authorization = "Bearer $token" }
Write-Host "Signed out $($r.revoked) session(s)." -ForegroundColor Green
