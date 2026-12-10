# Shared helpers for the CyberEarth scripts. Dot-source it: . "$PSScriptRoot\_common.ps1"
$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$EnvFile = Join-Path $ProjectRoot '.env'

function Get-EnvValue([string]$Name) {
    if (-not (Test-Path $EnvFile)) { return '' }
    foreach ($line in [IO.File]::ReadAllLines($EnvFile)) {
        if ($line -match "^\s*$([regex]::Escape($Name))\s*=(.*)$") { return $Matches[1].Trim().Trim("'").Trim('"') }
    }
    return ''
}

# Sets one variable in .env, keeping every other line exactly as it is. Writes UTF-8 without BOM.
function Set-EnvValue([string]$Name, [string]$Value) {
    $lines = [System.Collections.Generic.List[string]]::new()
    if (Test-Path $EnvFile) { $lines.AddRange([IO.File]::ReadAllLines($EnvFile)) }
    $found = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match "^\s*$([regex]::Escape($Name))\s*=") { $lines[$i] = "$Name=$Value"; $found = $true }
    }
    if (-not $found) { $lines.Add("$Name=$Value") }
    [IO.File]::WriteAllLines($EnvFile, $lines, (New-Object Text.UTF8Encoding $false))
}

# Docker writes normal progress to stderr; Windows PowerShell 5.1 would turn that into errors.
# Run docker with 'Continue' and judge success by its exit code instead.
function Invoke-Docker {
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { docker @args 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $prev }
}

function Wait-Docker([int]$TimeoutSeconds = 240) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        Invoke-Docker info --format '{{.ServerVersion}}' | Out-Null
        if ($LASTEXITCODE -eq 0) { return $true }
        Start-Sleep -Seconds 5
    }
    return $false
}

function Invoke-Compose {
    Push-Location $ProjectRoot
    try {
        Invoke-Docker compose @args
        if ($LASTEXITCODE -ne 0) { throw "docker compose $($args -join ' ') failed (exit $LASTEXITCODE)" }
    } finally { Pop-Location }
}
