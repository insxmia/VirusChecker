# VirusChecker control panel. Open with VirusChecker.bat.
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$here = $PSScriptRoot
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Start-Process powershell -Verb RunAs -WindowStyle Hidden -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    return
}

function Get-ProtectionStatus {
    $s = [ordered]@{}
    $svc = Get-Service WinDefend -ErrorAction SilentlyContinue
    $mp  = Get-MpComputerStatus -ErrorAction SilentlyContinue
    $pol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -ErrorAction SilentlyContinue
    $ifeo = (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\MpCmdRun.exe' -ErrorAction SilentlyContinue).Debugger
    $s.DefenderOn = [bool]($mp -and $mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled)
    $problems = @()
    if ($svc -and $svc.StartType -eq 'Disabled') { $problems += 'service disabled' }
    if ($svc -and $svc.Status -ne 'Running')     { $problems += 'service stopped' }
    if ($pol.DisableAntiSpyware -eq 1 -or $pol.DisableAntiVirus -eq 1) { $problems += 'turned off by policy' }
    if ($ifeo) { $problems += 'scan tool hijacked' }
    if ($mp -and -not $mp.RealTimeProtectionEnabled) { $problems += 'real-time protection off' }
    $s.DefenderProblems = $problems
    $s.UacOn = (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA -ne 0
    $s.Tamper = if ($mp) { $mp.IsTamperProtected } else { $null }
    return $s
}

$form = New-Object System.Windows.Forms.Form
$form.Text = 'VirusChecker'
$form.Size = New-Object System.Drawing.Size(460, 470)
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedSingle'
$form.MaximizeBox = $false
$form.Font = New-Object System.Drawing.Font('Segoe UI', 10)

$title = New-Object System.Windows.Forms.Label
$title.Text = 'VirusChecker'
$title.Font = New-Object System.Drawing.Font('Segoe UI', 16, [System.Drawing.FontStyle]::Bold)
$title.Location = '20,12'; $title.AutoSize = $true
$form.Controls.Add($title)

$defLabel = New-Object System.Windows.Forms.Label
$defLabel.Location = '20,55'; $defLabel.Size = '410,44'
$defLabel.Font = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold)
$form.Controls.Add($defLabel)

$uacLabel = New-Object System.Windows.Forms.Label
$uacLabel.Location = '20,100'; $uacLabel.Size = '410,22'
$uacLabel.Font = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold)
$form.Controls.Add($uacLabel)

function New-Button($text, $y, $handler) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $text; $b.Location = "20,$y"; $b.Size = '405,40'
    $b.Add_Click($handler)
    $form.Controls.Add($b)
    return $b
}

function Start-Script($file, $argString, [switch]$Close) {
    $keep = if ($Close) { '' } else { '-NoExit' }
    $p = Start-Process powershell -PassThru -ArgumentList "-NoProfile -ExecutionPolicy Bypass $keep -File `"$(Join-Path $here $file)`" $argString"
    return $p
}

$btnDefender = New-Button 'Force Defender back ON' 135 {
    $msg = "This will undo what switched Defender off:`n`n" +
           "- remove the hijack on Defender's scan tool`n" +
           "- remove the policies that disable Defender`n" +
           "- set Defender's services back to Windows defaults`n" +
           "- start Defender and update its definitions`n`n" +
           "If you turned Defender off on purpose with a tool, that tool may switch it off again.`n`nContinue?"
    if ([System.Windows.Forms.MessageBox]::Show($msg, 'Force Defender back ON', 'YesNo', 'Warning') -eq 'Yes') {
        Start-Script 'RestoreDefender.ps1' '' | Out-Null
    }
}
$btnSafe = New-Button 'Finish in Safe Mode (if Windows blocked the fix)' 180 {
    $msg = "Use this only if 'Force Defender back ON' said Windows refused to change Defender's services.`n`n" +
           "Your PC will restart into Safe Mode. Log in; the fix runs by itself and the PC restarts normally.`n`n" +
           "Save your work first. Schedule it now?"
    if ([System.Windows.Forms.MessageBox]::Show($msg, 'Finish in Safe Mode', 'YesNo', 'Warning') -eq 'Yes') {
        $p = Start-Script 'RestoreDefender.ps1' '-ScheduleSafeMode' -Close
        $p.WaitForExit()
        if ([System.Windows.Forms.MessageBox]::Show('Restart now?', 'Finish in Safe Mode', 'YesNo') -eq 'Yes') { shutdown /r /t 5 }
    }
}
$btnUac = New-Button 'Turn UAC back ON' 225 {
    if ([System.Windows.Forms.MessageBox]::Show("Turn User Account Control back on (Windows default level)?`nTakes effect after a restart.", 'UAC', 'YesNo') -eq 'Yes') {
        Start-Script 'RestoreDefender.ps1' '-UacOnly' | Out-Null
    }
}
New-Button 'Quick scan  (~5-15 min)' 280 { Start-Script 'VirusChecker.ps1' '-Mode Quick' | Out-Null } | Out-Null
New-Button 'FULL scan of entire PC  (1-3+ hours)' 325 { Start-Script 'VirusChecker.ps1' '-Mode Full' | Out-Null } | Out-Null
New-Button 'Open reports folder' 370 {
    $r = Join-Path (Split-Path $here -Parent) 'Reports'; New-Item -ItemType Directory $r -Force | Out-Null; Start-Process explorer $r
} | Out-Null

function Update-Status {
    $s = Get-ProtectionStatus
    if ($s.DefenderOn) {
        $t = 'Defender: ON'
        if ($s.Tamper -eq $false) { $t += "  (turn on Tamper Protection in Windows Security)" }
        $defLabel.Text = $t; $defLabel.ForeColor = 'ForestGreen'
        $btnDefender.Enabled = $false; $btnDefender.Text = 'Defender is ON'
    } else {
        $defLabel.Text = 'Defender: OFF - your PC has no virus protection' +
                         $(if ($s.DefenderProblems) { "`n(" + ($s.DefenderProblems -join ', ') + ')' } else { '' })
        $defLabel.ForeColor = 'Firebrick'
        $btnDefender.Enabled = $true; $btnDefender.Text = 'Force Defender back ON'
    }
    if ($s.UacOn) { $uacLabel.Text = 'UAC: ON'; $uacLabel.ForeColor = 'ForestGreen'; $btnUac.Enabled = $false }
    else          { $uacLabel.Text = 'UAC: OFF - any program gets admin rights silently'; $uacLabel.ForeColor = 'Firebrick'; $btnUac.Enabled = $true }
}

Update-Status
# Refresh the status lines every 5 s so they update after a fix runs.
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 5000
$timer.Add_Tick({ Update-Status })
$timer.Start()
[void]$form.ShowDialog()
$timer.Stop()
