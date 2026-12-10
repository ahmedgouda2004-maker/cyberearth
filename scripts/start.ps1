# Starts CyberEarth: waits for Docker Desktop, then brings every container up.
# Used by the logon task (install-autostart.ps1); safe to run any time.
. "$PSScriptRoot\_common.ps1"

$log = Join-Path $ProjectRoot 'backups\startup.log'
New-Item -ItemType Directory -Force (Split-Path $log) | Out-Null
function Write-Log($m) { "$(Get-Date -Format s)  $m" | Tee-Object -FilePath $log -Append }

# Start Docker Desktop if it is not running yet.
if (-not (Get-Process 'Docker Desktop' -ErrorAction SilentlyContinue)) {
    $exe = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
    if (Test-Path $exe) { Start-Process $exe; Write-Log 'Started Docker Desktop' }
}

if (-not (Wait-Docker 300)) { Write-Log 'Docker did not become ready within 5 minutes'; exit 1 }

$profiles = @()
if ((Get-EnvValue 'ENABLE_TUNNEL') -eq 'true') { $profiles = @('--profile', 'tunnel') }
Invoke-Compose @profiles up -d 2>&1 | ForEach-Object { Write-Log $_ }
Write-Log 'CyberEarth is up: http://localhost:8080'
