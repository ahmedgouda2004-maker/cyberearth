# Registers a Windows scheduled task that starts CyberEarth when you sign in
# (backup to Docker Desktop's own "Start when you sign in" setting).
# Remove it again with:  Unregister-ScheduledTask -TaskName CyberEarth -Confirm:$false
. "$PSScriptRoot\_common.ps1"

$script = Join-Path $PSScriptRoot 'start.ps1'
$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$script`""
$trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$trigger.Delay = 'PT1M'   # give Windows a minute to settle after sign-in
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 5)

Register-ScheduledTask -TaskName 'CyberEarth' -Action $action -Trigger $trigger -Settings $settings `
    -Description 'Starts Docker Desktop and the CyberEarth containers after sign-in' -Force | Out-Null
Write-Host "Scheduled task 'CyberEarth' registered: it runs 1 minute after you sign in."
