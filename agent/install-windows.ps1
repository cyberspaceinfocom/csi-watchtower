<#
.SYNOPSIS
  CSI WatchTower — Standalone Windows Client Agent Installer (Scheduled Task)
.EXAMPLE
  .\agent\install-windows.ps1 -Server "http://192.168.1.10:8092" -Key "wt_your_key"
#>
param(
    [Parameter(Mandatory=$true)][string]$Server,
    [Parameter(Mandatory=$true)][string]$Key
)

$ErrorActionPreference = "Stop"
$InstallDir = "C:\ProgramData\CSI-WatchTower-Agent"
$ServerClean = $Server.TrimEnd("/")

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Path (Join-Path $PSScriptRoot "watchtower_bridge.py") -Destination "$InstallDir\watchtower_bridge.py" -Force

$Py = (Get-Command python -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
if (-not $Py) { $Py = (Get-Command py -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source) }
if (-not $Py) {
    Write-Error "Python 3.10+ is required. Install from https://www.python.org/downloads/ (check 'Add to PATH') and retry."
    exit 1
}

& $Py -m pip install --quiet --upgrade psutil httpx

$Runner = @"
`$env:WATCHTOWER_SERVER = "$ServerClean"
`$env:WATCHTOWER_AGENT_KEY = "$Key"
& "$Py" "$InstallDir\watchtower_bridge.py" --interval 30
"@
Set-Content -Path "$InstallDir\run_agent.ps1" -Value $Runner -Encoding UTF8

$TaskName = "CSI-WatchTower-Agent"
$Action   = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$InstallDir\run_agent.ps1`""
$Trigger1 = New-ScheduledTaskTrigger -AtStartup
$Trigger2 = New-ScheduledTaskTrigger -AtLogOn
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger @($Trigger1, $Trigger2) -Settings $Settings -User "SYSTEM" -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Host "[+] CSI WatchTower Agent installed & running as Scheduled Task '$TaskName'!" -ForegroundColor Green
Write-Host "    Verify endpoint at: $ServerClean (Tab 3: Endpoints)" -ForegroundColor Cyan
