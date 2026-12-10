# Sets the CyberEarth sign-in (username + password) used on every entrance: this laptop, Wi-Fi and the
# external link. Only a bcrypt hash is stored in .env; the password is never shown or written anywhere.
# Changing the password signs out everyone who is currently signed in.
. "$PSScriptRoot\_common.ps1"

$current = Get-EnvValue 'DASHBOARD_USER'
$default = if ($current) { $current } else { 'cyberearth' }
$user = Read-Host "Dashboard username (Enter keeps `"$default`")"
if (-not $user) { $user = $default }
if ($user -notmatch '^[A-Za-z0-9._-]{3,32}$') { throw 'Username: 3-32 letters, digits, dot, dash or underscore.' }

$p1 = Read-Host 'New password (min 12 characters)' -AsSecureString
$p2 = Read-Host 'Repeat password' -AsSecureString
$plain1 = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($p1))
$plain2 = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($p2))
if ($plain1 -ne $plain2) { throw 'Passwords do not match.' }
if ($plain1.Length -lt 12) { throw 'Use at least 12 characters.' }
# Only printable ASCII: identical on every keyboard and browser, and the hashing below keeps exactly these bytes.
if ($plain1 -cnotmatch '^[\x21-\x7E]+$') { throw 'Use only English letters, digits and symbols (no spaces or other alphabets).' }

# Hash with Caddy's bcrypt (cost 14); the password goes through stdin, never on a Windows command line.
$ErrorActionPreference = 'Continue'
# Windows PowerShell adds a BOM and CR/LF to piped text and strips double quotes from native arguments,
# so the container keeps only printable ASCII (the password was validated as exactly that).
$inner = 'set -f; P=$(head -n 1 | tr -cd ''\041-\176''); exec caddy hash-password --plaintext $P'
$hash = "$($plain1 | docker run --rm -i caddy:2 sh -c $inner 2>$null | Select-Object -Last 1)".Trim()
$ErrorActionPreference = 'Stop'
$plain1 = $null; $plain2 = $null
if ($hash -notmatch '^\$2[aby]\$') { throw 'Could not create the password hash (is Docker running?).' }

Set-EnvValue 'DASHBOARD_USER' $user
Set-EnvValue 'DASHBOARD_PASSWORD_HASH' ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($hash)))
Invoke-Compose up -d backend | Out-Null   # applies the new sign-in now (otherwise within a minute)
Write-Host "Saved. Sign in as '$user'. Everyone who was signed in has been signed out." -ForegroundColor Green
