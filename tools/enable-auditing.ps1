$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$log = Join-Path $root 'logs\audit-setup.log'
New-Item -ItemType Directory -Force -Path (Split-Path $log) | Out-Null

function Write-Log($msg) {
  $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $msg"
  Write-Host $line
  Add-Content -Path $log -Value $line
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  Write-Log 'Elevating...'
  Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
  exit
}

Write-Log '=== audit setup start ==='

auditpol /set /subcategory:"Process Creation" /success:enable 2>&1 | ForEach-Object { Write-Log $_ }
auditpol /set /subcategory:"Process Termination" /success:enable 2>&1 | ForEach-Object { Write-Log $_ }

$policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
New-ItemProperty -Path $policy -Name IncludeCmdLineInProcessCreationEvents -PropertyType DWord -Value 1 -Force | Out-Null
Write-Log 'Enabled full command line capture in process creation events'

foreach ($channel in @(
  'Microsoft-Windows-DNS-Client/Operational',
  'Microsoft-Windows-TaskScheduler/Operational',
  'Microsoft-Windows-PowerShell/Operational',
  'Microsoft-Windows-Windows Defender/Operational',
  'Microsoft-Windows-Shell-Core/Operational'
)) {
  wevtutil sl $channel /e:true /ms:16777216 2>&1 | ForEach-Object { Write-Log "$channel : $_" }
}

$sysmon = Get-Command sysmon64.exe,sysmon.exe -ErrorAction SilentlyContinue | Select-Object -First 1
if ($sysmon) {
  Write-Log "Sysmon found at $($sysmon.Source)"
} else {
  Write-Log 'Sysmon not installed (optional). Process creation auditing is enabled instead.'
}

Write-Log '=== audit setup complete ==='
