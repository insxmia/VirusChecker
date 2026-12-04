<#
.SYNOPSIS
    Forces Microsoft Defender back on after it was disabled by a "Defender
    disabler" tool or by malware. Optionally turns UAC back on.

    1. Removes Image-File-Execution-Options "Debugger" hijacks on Defender files
    2. Removes the group-policy values that switch Defender off
    3. Sets Defender's services/drivers back to their Windows defaults
    4. Starts Defender, re-enables real-time protection, updates definitions

    Windows protects Defender's service settings. If step 3 is refused even as
    Administrator, run with -ScheduleSafeMode: the PC restarts into Safe Mode,
    this script runs there automatically, takes the PC out of Safe Mode, and
    restarts normally.

.PARAMETER Uac           Also turn User Account Control back on (needs restart).
.PARAMETER UacOnly       Only turn UAC back on.
.PARAMETER ScheduleSafeMode  Run the fix from Safe Mode on next restart.
.PARAMETER InSafeMode    Internal: used by the Safe Mode pass.
#>
[CmdletBinding()]
param(
    [switch]$Uac,
    [switch]$UacOnly,
    [switch]$ScheduleSafeMode,
    [switch]$InSafeMode
)

$ErrorActionPreference = 'Continue'
$logDir = "$env:ProgramData\VirusChecker"
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$log = Join-Path $logDir 'RestoreDefender.log'

function Say($msg, $color = 'White') {
    Write-Host "  $msg" -ForegroundColor $color
    Add-Content -Path $log -Value ("{0}  {1}" -f (Get-Date -Format s), $msg)
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host '  Needs Administrator. Restarting elevated...' -ForegroundColor Yellow
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    foreach ($k in $PSBoundParameters.Keys) { $argList += "-$k" }
    Start-Process powershell -Verb RunAs -ArgumentList $argList
    return
}

Say "==== RestoreDefender started (SafeMode pass: $InSafeMode) ====" Cyan

# Safe Mode pass: get out of Safe Mode FIRST so a failure can never trap the PC there.
if ($InSafeMode) {
    bcdedit /deletevalue '{current}' safeboot | Out-Null
    Say 'Safe Mode boot flag removed (next restart is normal).' Green
}

# ---------------------------------------------------------------- UAC
function Enable-Uac {
    $k = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System'
    Set-ItemProperty $k -Name EnableLUA -Value 1 -Type DWord
    Set-ItemProperty $k -Name ConsentPromptBehaviorAdmin -Value 5 -Type DWord   # Windows default
    Set-ItemProperty $k -Name PromptOnSecureDesktop -Value 1 -Type DWord
    Say 'UAC turned back on (Windows default level). Takes effect after restart.' Green
}
if ($UacOnly) {
    Enable-Uac
    Say 'Done. Restart your PC to finish.' Yellow
    return
}

# ---------------------------------------------------------------- schedule safe mode
if ($ScheduleSafeMode) {
    # Keep a stable copy so the Safe Mode pass doesn't depend on where this file lives.
    $stable = Join-Path $logDir 'RestoreDefender.ps1'
    if ($PSCommandPath -ne $stable) { Copy-Item -LiteralPath $PSCommandPath -Destination $stable -Force }
    $cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$stable`" -InSafeMode"
    if ($Uac) { $cmd += ' -Uac' }
    # A leading * makes RunOnce run even in Safe Mode.
    Set-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce' -Name '*RestoreDefender' -Value $cmd
    bcdedit /set '{current}' safeboot minimal | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Remove-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce' -Name '*RestoreDefender'
        Say 'Could not set Safe Mode boot (BitLocker/Secure Boot policy?). Nothing changed.' Red
        return
    }
    Say 'Scheduled. On restart, Windows boots into Safe Mode; log in and the fix runs by itself,' Yellow
    Say 'then the PC restarts normally. (Escape hatch if anything goes wrong: in Safe Mode run' Yellow
    Say 'msconfig > Boot tab > untick "Safe boot" > OK > restart.)' Yellow
    return
}

# ---------------------------------------------------------------- 1. IFEO hijacks
$defenderExes = 'MpCmdRun.exe', 'MsMpEng.exe', 'NisSrv.exe', 'MpDefenderCoreService.exe', 'SecHealthUI.exe',
                'SecurityHealthService.exe', 'SecurityHealthSystray.exe', 'SecurityHealthHost.exe', 'smartscreen.exe',
                'ConfigSecurityPolicy.exe', 'MsSense.exe', 'MpUXSrv.exe', 'MRT.exe'
$ifeo = 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
foreach ($exe in $defenderExes) {
    foreach ($root in $ifeo, ($ifeo -replace 'Software\\', 'Software\WOW6432Node\')) {
        $k = Join-Path $root $exe
        if ((Get-ItemProperty $k -ErrorAction SilentlyContinue).Debugger) {
            Remove-ItemProperty $k -Name Debugger
            Say "Removed hijack: $exe no longer redirected." Green
        }
    }
}

# ---------------------------------------------------------------- 2. policies
$polRoots = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender',
            'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center',
            'HKLM:\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection'
foreach ($root in $polRoots) {
    if (-not (Test-Path $root)) { continue }
    foreach ($key in @(Get-Item $root) + @(Get-ChildItem $root -Recurse)) {
        if ($key.PSChildName -match '^Exclusions') { continue }   # leave exclusions to the user
        foreach ($name in $key.GetValueNames()) {
            if ($name -match '^(Disable|UILockdown|HideSystray|ServiceKeepAlive)') {
                Remove-ItemProperty -Path $key.PSPath -Name $name
                Say "Removed policy: $($key.Name -replace '^HKEY_LOCAL_MACHINE','HKLM')\$name" Green
            }
        }
    }
}

# ---------------------------------------------------------------- 3. services
# Windows 10/11 default start types: 0=boot 2=automatic 3=manual
$defaults = [ordered]@{
    WinDefend = 2; WdNisSvc = 3; WdFilter = 0; WdBoot = 0; WdNisDrv = 3
    SecurityHealthService = 3; Sense = 3; wscsvc = 2
}
$blocked = @()
foreach ($svc in $defaults.Keys) {
    $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc"
    if (-not (Test-Path $k)) { Say "Service $svc is missing from this PC (Defender may have been removed)." Red; continue }
    $cur = (Get-ItemProperty $k).Start
    if ($cur -eq $defaults[$svc]) { continue }
    try {
        Set-ItemProperty $k -Name Start -Value $defaults[$svc] -Type DWord -ErrorAction Stop
        Say "Service $svc start type $cur -> $($defaults[$svc])." Green
    } catch {
        $blocked += $svc
        Say "Windows refused to change $svc ($($_.Exception.Message.Trim()))." Yellow
    }
}

if ($Uac) { Enable-Uac }

if ($blocked) {
    Say ''
    Say "Windows protects these services: $($blocked -join ', ')." Yellow
    Say 'Fix: click "Finish in Safe Mode" in VirusChecker (or run this script with -ScheduleSafeMode).' Yellow
    return
}

# ---------------------------------------------------------------- 4. start + verify
if ($InSafeMode) {
    Say 'Safe Mode pass complete. Restarting normally in 15 seconds...' Cyan
    shutdown /r /t 15 /c "RestoreDefender finished - restarting normally"
    return
}

Start-Service WinDefend -ErrorAction SilentlyContinue
Start-Sleep -Seconds 3
$svc = Get-Service WinDefend
if ($svc.Status -ne 'Running') {
    Say 'Settings are fixed. Defender will start after you RESTART the PC (its driver loads at boot).' Yellow
    Say 'After restarting, open VirusChecker again: the status should say Defender ON.' Yellow
    return
}

Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false `
                 -DisableScriptScanning $false -DisableBlockAtFirstSeen $false -ErrorAction SilentlyContinue
Say 'Updating virus definitions...'
Update-MpSignature -ErrorAction SilentlyContinue
$st = Get-MpComputerStatus -ErrorAction SilentlyContinue
if ($st -and $st.AntivirusEnabled -and $st.RealTimeProtectionEnabled) {
    Say "Defender is ON. Real-time protection ON. Definitions: $($st.AntivirusSignatureVersion)" Green
} else {
    Say 'Defender service runs but protection is not fully on yet. Restart the PC and check again.' Yellow
}
Say 'Last step only you can do: Windows Security > Virus & threat protection settings > turn ON Tamper Protection.' Cyan
Start-Process 'windowsdefender://threatsettings' -ErrorAction SilentlyContinue
