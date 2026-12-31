param(
    [string]$BinPath = "$PSScriptRoot\osf-vlan.exe",
    [string]$ConfigPath = "",
    [string]$ConfigDir = "",
    [string]$ServiceName = "OpenSpaceFixVlan",
    [switch]$Uninstall
)

$LegacyTaskName = "OpenSpaceFix-VLAN"
$InstallDir = Join-Path $env:ProgramFiles "OpenSpaceFix\service"

if ($Uninstall) {
    sc.exe stop $ServiceName | Out-Null
    sc.exe delete $ServiceName | Out-Null
    schtasks /Delete /TN $LegacyTaskName /F 2>$null | Out-Null
    Remove-NetFirewallRule -Group 'OpenSpaceFix' -ErrorAction SilentlyContinue
    Write-Host "Removed Windows service '$ServiceName' (and any legacy startup task '$LegacyTaskName')."
    exit 0
}

if (-not $ConfigPath -and -not $ConfigDir) {
    $ConfigPath = "$PSScriptRoot\osf-vlan.ini"
}

if ($ConfigPath -and $ConfigDir) {
    Write-Error "Specify either -ConfigPath or -ConfigDir, not both."
    exit 1
}

if ($ServiceName -notmatch '^[A-Za-z0-9_-]{1,64}$') {
    Write-Error "Invalid -ServiceName: '$ServiceName'"
    exit 1
}

foreach ($val in @($BinPath, $ConfigPath, $ConfigDir)) {
    if ($val -and ($val -match '[";''`$|&\x00-\x1f]')) {
        Write-Error "Refusing path containing unsafe characters: $val"
        exit 1
    }
}

if ($ConfigDir -and -not [System.IO.Path]::IsPathRooted($ConfigDir)) {
    Write-Error "-ConfigDir must be an absolute path: $ConfigDir"
    exit 1
}

$Targets = @($BinPath)
if ($ConfigPath) { $Targets += $ConfigPath }
if ($ConfigDir) { $Targets += $ConfigDir }
foreach ($p in $Targets) {
    $check = $p
    while ($check) {
        if ((Test-Path -LiteralPath $check) -and ((Get-Item -LiteralPath $check -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            Write-Error "Refusing to use symlink/reparse point: $check"
            exit 1
        }
        $parent = Split-Path -Parent $check
        if ($parent -eq $check) { break }
        $check = $parent
    }
}

if (-not (Test-Path -LiteralPath $BinPath -PathType Leaf)) {
    Write-Error "osf-vlan.exe not found at $BinPath"
    exit 1
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
icacls $InstallDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to lock down ACLs on InstallDir: $InstallDir"
    exit 1
}

$DstExe = Join-Path $InstallDir "osf-vlan.exe"
Copy-Item -LiteralPath $BinPath -Destination $DstExe -Force

$SrcWintun = Join-Path (Split-Path -Parent $BinPath) "wintun.dll"
if (-not (Test-Path -LiteralPath $SrcWintun -PathType Leaf)) {
    Write-Error "Required wintun.dll not found next to $BinPath"
    exit 1
}
if ((Get-Item -LiteralPath $SrcWintun -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    Write-Error "Refusing to use symlink/reparse point: $SrcWintun"
    exit 1
}
$DstWintun = Join-Path $InstallDir "wintun.dll"
Copy-Item -LiteralPath $SrcWintun -Destination $DstWintun -Force
$sig = Get-AuthenticodeSignature -LiteralPath $DstWintun
$expectedThumbprint = 'DF98E075A012ED8C86FBCF14854B8F9555CB3D45'
$expectedAmd64Sha256 = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
$wintunSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $DstWintun).Hash.ToLowerInvariant()
$sigTrusted = ($sig.Status -eq 'Valid') -and (
    ($null -ne $sig.SignerCertificate -and $sig.SignerCertificate.Thumbprint -eq $expectedThumbprint) -or
    ($env:PROCESSOR_ARCHITECTURE -eq 'AMD64' -and $wintunSha -eq $expectedAmd64Sha256)
)
if (-not $sigTrusted) {
    Remove-Item -LiteralPath $DstWintun -Force -ErrorAction SilentlyContinue
    Write-Error "Invalid or untrusted Authenticode signature / checksum on wintun.dll"
    exit 1
}

if ($ConfigDir) {
    New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null
    icacls $ConfigDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to lock down ACLs on ConfigDir: $ConfigDir"
        exit 1
    }
    $SvcArgs = '\"' + $DstExe + '\" --service --config-dir \"' + $ConfigDir + '\"'
} else {
    $DstCfg = Join-Path $InstallDir "osf-vlan.ini"
    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        Push-Location $InstallDir
        try {
            & $DstExe --write-config $DstCfg
            if ($LASTEXITCODE -ne 0) {
                Write-Error "Failed to generate default service config at $DstCfg"
                exit $LASTEXITCODE
            }
        } finally {
            Pop-Location
        }
    } else {
        Copy-Item -LiteralPath $ConfigPath -Destination $DstCfg -Force
    }
    icacls $DstCfg /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to lock down ACLs on DstCfg: $DstCfg"
        exit 1
    }
    $SvcArgs = '\"' + $DstExe + '\" --service --config \"' + $DstCfg + '\"'
}

# Remove legacy scheduled task if present so both don't fight over the same TUN adapter.
schtasks /Delete /TN $LegacyTaskName /F 2>$null | Out-Null

sc.exe query $ServiceName 2>$null | Out-Null
$Verb = if ($LASTEXITCODE -eq 0) { "config" } else { "create" }
if ($Verb -eq "config") {
    sc.exe stop $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}

sc.exe $Verb $ServiceName binPath= $SvcArgs start= auto DisplayName= "OpenSpaceFix Virtual LAN Headless Service"
if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to $Verb Windows service '$ServiceName'."
    exit $LASTEXITCODE
}
$qcOut = (sc.exe qc $ServiceName) -join "`n"
if ($qcOut -notlike "*`"$DstExe`"*") {
    sc.exe delete $ServiceName | Out-Null
    Write-Error "Service '$ServiceName' binPath verification failed (expected quoted path to '$DstExe')."
    exit 1
}
sc.exe description $ServiceName "Persistent headless OpenSpaceFix Virtual LAN service (live .ini hot-reload enabled)." | Out-Null
sc.exe start $ServiceName
if ($LASTEXITCODE -eq 0) {
    Write-Host "Installed & started native Windows SCM service '$ServiceName' ($SvcArgs)."
    Write-Host "Edit the .ini file(s) to hot-reload firewall, bridge, allowlist, or room settings dynamically."
}
