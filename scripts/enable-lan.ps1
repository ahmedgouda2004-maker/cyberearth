# Opens CyberEarth to other devices on your Wi-Fi: https://<laptop-ip>:8443 (password protected).
# Run in an ADMINISTRATOR PowerShell (it adds a firewall rule for Private networks only).
# Undo with:  scripts\enable-lan.ps1 -Disable
param([switch]$Disable)
. "$PSScriptRoot\_common.ps1"

$ruleName = 'CyberEarth LAN (8443)'
if ($Disable) {
    Set-EnvValue 'LAN_BIND' '127.0.0.1'
    Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    Invoke-Compose up -d caddy | Out-Null
    Write-Host 'LAN access disabled.'; exit 0
}

$hash = Get-EnvValue 'DASHBOARD_PASSWORD_HASH'
if (-not $hash) { throw 'Set a dashboard password first: scripts\set-dashboard-password.ps1' }

$wifi = Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)' -and $_.InterfaceAlias -notmatch 'vEthernet|WSL|Loopback' } |
    Sort-Object { $_.InterfaceAlias -notmatch 'Wi-?Fi|Wireless' } | Select-Object -First 1
if (-not $wifi) { throw 'No Wi-Fi / Ethernet IPv4 address found.' }

$netCategory = (Get-NetConnectionProfile -InterfaceIndex $wifi.InterfaceIndex).NetworkCategory
if ($netCategory -ne 'Private') {
    Write-Warning "This network is '$netCategory'. Set it to Private in Settings > Network & internet > Wi-Fi > <your network> first; the rule only opens the port on Private networks."
}

Set-EnvValue 'LAN_BIND' '0.0.0.0'
Set-EnvValue 'LAN_HOST' $wifi.IPAddress
Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow -Profile Private | Out-Null
Invoke-Compose up -d caddy | Out-Null
Write-Host "LAN access on: https://$($wifi.IPAddress):8443  (accept the certificate warning once on each device)" -ForegroundColor Green
Write-Host 'If your router gives the laptop a new IP later, run this script again.'
