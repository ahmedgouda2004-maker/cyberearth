# Creates a random ADMIN_TOKEN in .env (enables /api/admin/* on this laptop, used by status.ps1).
# Does nothing if a token already exists. The token is never printed.
. "$PSScriptRoot\_common.ps1"

if (Get-EnvValue 'ADMIN_TOKEN') { Write-Host 'ADMIN_TOKEN already set; nothing changed.'; exit 0 }
$bytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
Set-EnvValue 'ADMIN_TOKEN' (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
Invoke-Compose up -d backend | Out-Null
Write-Host 'ADMIN_TOKEN created and the backend restarted.' -ForegroundColor Green
