<#
.SYNOPSIS
    Standalone uninstaller for the OpenSpaceFix Virtual LAN (osf-vlan) service,
    legacy scheduled task, firewall rules, and installed service files.
    Works even after OpenSpaceFix binaries/folders have been deleted.
#>
$ErrorActionPreference = "SilentlyContinue"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Please run this script in an Administrator PowerShell prompt."
    exit 1
}

$ServiceName = "OpenSpaceFixVlan"
$LegacyTaskName = "OpenSpaceFix-VLAN"
$ServiceDir = Join-Path $env:ProgramFiles "OpenSpaceFix\service"
$ParentDir = Join-Path $env:ProgramFiles "OpenSpaceFix"

Write-Host "Stopping and deleting Windows service '$ServiceName'..."
sc.exe stop $ServiceName | Out-Null
Start-Sleep -Seconds 1
sc.exe delete $ServiceName | Out-Null

Write-Host "Removing legacy scheduled task '$LegacyTaskName' (if present)..."
schtasks /Delete /TN $LegacyTaskName /F | Out-Null

Write-Host "Removing scoped Windows Defender Firewall rules (Group: OpenSpaceFix)..."
Remove-NetFirewallRule -Group "OpenSpaceFix" -ErrorAction SilentlyContinue

if (Test-Path $ServiceDir) {
    Write-Host "Removing service directory '$ServiceDir'..."
    Remove-Item -Recurse -Force $ServiceDir
}
if ((Test-Path $ParentDir) -and ((Get-ChildItem -Force $ParentDir | Measure-Object).Count -eq 0)) {
    Remove-Item -Force $ParentDir
}

Write-Host "OpenSpaceFix Virtual LAN service and rules removed cleanly."
