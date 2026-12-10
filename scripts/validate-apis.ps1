# Runs the live API validation inside the backend container and shows the report.
# Add -Blacklist to also test AbuseIPDB's blacklist endpoint (uses 1 of its 5 free calls a day).
param([switch]$Blacklist)
. "$PSScriptRoot\_common.ps1"

$extra = @(); if ($Blacklist) { $extra = @('--blacklist') }
Invoke-Compose exec -T backend node dist/validate.js @extra
Write-Host "`nReport saved to backups\api-validation-report.md"
