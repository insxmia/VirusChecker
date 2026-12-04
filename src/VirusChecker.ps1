<#
.SYNOPSIS
    VirusChecker - a whole-PC malware sweep for Windows 10/11.

.DESCRIPTION
    Layer 1: Microsoft Defender engine (real signatures, updated first) runs a
             FULL scan of every fixed drive, plus a custom scan of every other
             attached drive (USB sticks, external disks).
    Layer 2: Its own heuristic hunt for things signature scanners often miss:
             persistence (Run keys, Startup folders, scheduled tasks, services,
             WMI subscriptions, Winlogon/IFEO hijacks), suspicious running
             processes, network connections, hosts-file tampering, Defender
             exclusions added by malware, proxy hijacks, and a file sweep of
             every drive for unsigned executables in risky places, double
             extensions and hidden executables.
    Layer 3: Optional: compares SHA256 hashes against your own bad-hash list.

    Nothing is deleted. Defender quarantines what it detects as usual; every
    heuristic finding is only REPORTED so you can decide.

.PARAMETER Mode
    Full  (default) - Defender full scan + file sweep of all drives.
    Quick           - Defender quick scan + heuristics, file sweep limited to
                      user folders, temp folders and ProgramData.

.PARAMETER SkipDefender
    Skip the Defender scan (heuristics only).

.PARAMETER BadHashFile
    Optional text file with one SHA256 hash per line. Every executable found
    is hashed and compared against it.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\VirusChecker.ps1
    powershell -ExecutionPolicy Bypass -File .\VirusChecker.ps1 -Mode Quick
#>
[CmdletBinding()]
param(
    [ValidateSet('Full', 'Quick')]
    [string]$Mode = 'Full',
    [switch]$SkipDefender,
    [switch]$NoOpen,
    [string]$BadHashFile,
    [string]$ReportFolder = (Join-Path (Split-Path $PSScriptRoot -Parent) 'Reports')
)

$ErrorActionPreference = 'SilentlyContinue'
$script:Findings = New-Object System.Collections.Generic.List[object]
$started = Get-Date

# ---------------------------------------------------------------- helpers
function Write-Section($text) {
    Write-Host ''
    Write-Host ('=' * 70) -ForegroundColor DarkCyan
    Write-Host "  $text" -ForegroundColor Cyan
    Write-Host ('=' * 70) -ForegroundColor DarkCyan
}

function Add-Finding {
    param(
        [ValidateSet('High', 'Medium', 'Low', 'Info')] [string]$Severity,
        [string]$Category,
        [string]$Item,
        [string]$Detail
    )
    $script:Findings.Add([pscustomobject]@{
        Severity = $Severity; Category = $Category; Item = $Item; Detail = $Detail
    })
    $color = @{ High = 'Red'; Medium = 'Yellow'; Low = 'Gray'; Info = 'DarkGray' }[$Severity]
    Write-Host ("  [{0,-6}] {1}: {2}" -f $Severity, $Category, $Item) -ForegroundColor $color
}

# Folders anyone (or malware running as you) can write to.
$script:RiskyPathRegex = '(?i)\\(AppData\\(Local|Roaming|LocalLow)|Temp|Tmp|Users\\Public|ProgramData|Downloads|\$Recycle\.Bin|Windows\\Temp|PerfLogs)\\'
# LOLBins and script hosts malware loves to abuse.
$script:LolbinRegex = '(?i)(powershell(\.exe)?.*(-e(nc|ncodedcommand)?\s|-w(indowstyle)?\s+h|iex|invoke-expression|downloadstring|frombase64)|mshta(\.exe)?|wscript(\.exe)?|cscript(\.exe)?|regsvr32(\.exe)?.*(/i:|scrobj)|rundll32(\.exe)?.*(javascript|\\appdata\\|\\temp\\|\\users\\public\\)|certutil(\.exe)?.*(-urlcache|-decode)|bitsadmin(\.exe)?.*/transfer)'

$script:SigCache = @{}
function Get-SigStatus([string]$path) {
    if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { return 'Missing' }
    if ($script:SigCache.ContainsKey($path)) { return $script:SigCache[$path] }
    $s = (Get-AuthenticodeSignature -LiteralPath $path).Status.ToString()
    $script:SigCache[$path] = $s
    return $s
}

# Pull the executable path out of a command line like: "C:\x\y.exe" -arg
function Get-ExePath([string]$cmd) {
    if (-not $cmd) { return $null }
    $cmd = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
    if ($cmd -match '^"([^"]+)"') { return $Matches[1] }
    if ($cmd -match '^(.+?\.(exe|dll|com|scr|bat|cmd|ps1|vbs|js|hta))(\s|,|$)') { return $Matches[1] }
    return ($cmd -split '\s')[0]
}

function Test-CommandLine([string]$category, [string]$name, [string]$cmd) {
    if (-not $cmd) { return }
    $exe = Get-ExePath $cmd
    if ($cmd -match $script:LolbinRegex) {
        Add-Finding High $category $name "Uses a script host / LOLBin in a suspicious way: $cmd"
        return
    }
    if ($exe -and $exe -match $script:RiskyPathRegex) {
        $sig = Get-SigStatus $exe
        if ($sig -ne 'Valid') {
            Add-Finding High $category $name "Runs an UNSIGNED file from a user-writable folder ($sig): $cmd"
        } else {
            Add-Finding Low $category $name "Runs a signed file from a user-writable folder: $cmd"
        }
        return
    }
    if ($exe -and (Test-Path -LiteralPath $exe -PathType Leaf)) {
        $sig = Get-SigStatus $exe
        if ($sig -ne 'Valid') { Add-Finding Medium $category $name "Target is not validly signed ($sig): $cmd" }
    }
}

# ---------------------------------------------------------------- preflight
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Host ''
Write-Host '  VirusChecker' -ForegroundColor Green
Write-Host "  Mode: $Mode   Admin: $isAdmin   Started: $started"
if (-not $isAdmin) {
    Write-Host '  WARNING: not running as Administrator. System folders, services and' -ForegroundColor Yellow
    Write-Host '  other users'' files cannot be fully checked. Use RunVirusChecker.bat.' -ForegroundColor Yellow
}

$drives = Get-CimInstance Win32_LogicalDisk | Where-Object { $_.DriveType -in 2, 3 } | ForEach-Object { $_.DeviceID + '\' }
Write-Host "  Drives found: $($drives -join ', ')"

# ---------------------------------------------------------------- 1. Defender
Write-Section '1. Microsoft Defender engine scan'
# Ways Defender gets switched off (by "Defender disabler" tools or by malware)
$pol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
if ($pol.DisableAntiSpyware -eq 1) { Add-Finding High 'Defender' 'Disabled by policy (DisableAntiSpyware=1)' 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender' }
if ($pol.DisableAntiVirus -eq 1)   { Add-Finding High 'Defender' 'Disabled by policy (DisableAntiVirus=1)' 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender' }
$rtp = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'
if ($rtp.DisableRealtimeMonitoring -eq 1) { Add-Finding High 'Defender' 'Real-time protection disabled by policy' '' }
foreach ($svc in 'WinDefend', 'WdNisSvc') {
    $s = Get-Service $svc
    if ($s -and $s.StartType -eq 'Disabled') { Add-Finding High 'Defender' "Service $svc is Disabled" 'Defender cannot start.' }
}
$otherAv = Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct | Where-Object displayName -ne 'Windows Defender'
if ($otherAv) { Add-Finding Info 'Antivirus' (($otherAv.displayName) -join ', ') 'Third-party antivirus registered with Windows.' }

$mp = Get-MpComputerStatus
if (-not $mp) {
    $sev = if ($otherAv) { 'Medium' } else { 'High' }
    Add-Finding $sev 'Defender' 'Defender engine not running' 'Defender scan cannot run, so this sweep is heuristics-only. Turn Defender back on and run again for a signature scan.'
} else {
    if (-not $mp.AntivirusEnabled)          { Add-Finding High 'Defender' 'Antivirus disabled' 'Defender antivirus is turned off.' }
    if (-not $mp.RealTimeProtectionEnabled) { Add-Finding High 'Defender' 'Real-time protection off' 'Real-time protection is disabled - malware often does this.' }
    if (-not $mp.BehaviorMonitorEnabled)    { Add-Finding Medium 'Defender' 'Behavior monitoring off' '' }
    if ($mp.IsTamperProtected -eq $false)   { Add-Finding Medium 'Defender' 'Tamper protection off' 'Turn on in Windows Security > Virus & threat protection settings.' }

    $pref = Get-MpPreference
    foreach ($ex in @($pref.ExclusionPath) + @($pref.ExclusionProcess) + @($pref.ExclusionExtension)) {
        if ($ex) { Add-Finding Medium 'Defender exclusion' $ex 'Defender skips this. Malware commonly adds exclusions for itself. Remove it if you did not add it.' }
    }
}

if ($SkipDefender) {
    Write-Host '  Skipped (-SkipDefender).'
} elseif ($mp) {
    Write-Host '  Updating virus definitions...'
    Update-MpSignature
    $since = Get-Date
    if ($Mode -eq 'Full') {
        Write-Host '  Running FULL scan of all fixed drives. This can take 1-3+ hours...' -ForegroundColor Yellow
        Start-MpScan -ScanType FullScan
        # Full scan covers fixed disks; scan removable/other drives explicitly.
        $removable = Get-CimInstance Win32_LogicalDisk | Where-Object { $_.DriveType -eq 2 } | ForEach-Object { $_.DeviceID + '\' }
        foreach ($d in $removable) {
            Write-Host "  Scanning removable drive $d ..."
            Start-MpScan -ScanType CustomScan -ScanPath $d
        }
    } else {
        Write-Host '  Running quick scan...'
        Start-MpScan -ScanType QuickScan
    }
    $threats = Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -ge $since.AddMinutes(-1) }
    $allRecent = Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -ge (Get-Date).AddDays(-30) }
    foreach ($t in $threats) {
        $name = (Get-MpThreat | Where-Object ThreatID -eq $t.ThreatID).ThreatName
        Add-Finding High 'Defender detection' $name ("Resources: " + ($t.Resources -join '; ') + " | Action success: $($t.ActionSuccess)")
    }
    if (-not $threats) { Write-Host '  Defender found no threats in this scan.' -ForegroundColor Green }
    if ($allRecent.Count -gt @($threats).Count) {
        Add-Finding Info 'Defender history' "$($allRecent.Count) detections in last 30 days" 'See Windows Security > Protection history.'
    }
}

# ---------------------------------------------------------------- 2. Persistence
Write-Section '2. Startup / persistence locations'

$runKeys = @(
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
)
foreach ($k in $runKeys) {
    $props = Get-ItemProperty -Path $k
    if (-not $props) { continue }
    foreach ($p in $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) {
        Test-CommandLine 'Run key' "$k\$($p.Name)" ([string]$p.Value)
    }
}

# Winlogon hijacks
$wl = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
if ($wl.Shell -and $wl.Shell -notmatch '^\s*explorer\.exe\s*$') { Add-Finding High 'Winlogon' 'Shell' "Shell is '$($wl.Shell)' (should be explorer.exe)" }
if ($wl.Userinit -and $wl.Userinit -notmatch '^\s*C:\\Windows\\system32\\userinit\.exe,?\s*$') { Add-Finding High 'Winlogon' 'Userinit' "Userinit is '$($wl.Userinit)'" }

# AppInit_DLLs
foreach ($k in 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
    $v = (Get-ItemProperty $k).AppInit_DLLs
    if ($v) { Add-Finding High 'AppInit_DLLs' $k "DLLs injected into every program: $v" }
}

# Image File Execution Options debugger hijacks
Get-ChildItem 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | ForEach-Object {
    $dbg = (Get-ItemProperty $_.PSPath).Debugger
    if ($dbg) { Add-Finding High 'IFEO hijack' $_.PSChildName "Launching this program actually runs: $dbg" }
}

# Startup folders (all users + every profile)
$startupDirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
Get-ChildItem 'C:\Users' -Directory | ForEach-Object {
    $startupDirs += Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
}
$shell = New-Object -ComObject WScript.Shell
foreach ($dir in $startupDirs) {
    Get-ChildItem -LiteralPath $dir -File -Force | Where-Object Name -ne 'desktop.ini' | ForEach-Object {
        $target = $_.FullName
        if ($_.Extension -eq '.lnk') {
            $lnk = $shell.CreateShortcut($_.FullName)
            $target = ('"' + $lnk.TargetPath + '" ' + $lnk.Arguments).Trim()
        }
        if ($_.Extension -match '(?i)\.(vbs|js|jse|vbe|hta|ps1|bat|cmd|wsf)$') {
            Add-Finding High 'Startup folder' $_.FullName 'Script file set to run at every logon.'
        } else {
            Test-CommandLine 'Startup folder' $_.FullName $target
        }
    }
}

# Scheduled tasks
Write-Host '  Checking scheduled tasks...'
Get-ScheduledTask | ForEach-Object {
    $task = $_
    foreach ($a in $task.Actions) {
        if ($a.Execute) {
            $cmd = ('"' + $a.Execute.Trim('"') + '" ' + $a.Arguments).Trim()
            $isMs = $task.TaskPath -like '\Microsoft\*'
            if ($isMs -and $cmd -notmatch $script:LolbinRegex -and $cmd -notmatch $script:RiskyPathRegex) { continue }
            Test-CommandLine 'Scheduled task' ($task.TaskPath + $task.TaskName) $cmd
        }
    }
}

# Services
Write-Host '  Checking services...'
Get-CimInstance Win32_Service | ForEach-Object {
    $exe = Get-ExePath $_.PathName
    if ($exe -and $exe -match '(?i)\\system32\\svchost\.exe$') { return }
    if ($_.PathName -match $script:RiskyPathRegex -or $_.PathName -match $script:LolbinRegex) {
        Test-CommandLine 'Service' "$($_.Name) ($($_.DisplayName))" $_.PathName
    } elseif ($exe -and (Test-Path -LiteralPath $exe) -and (Get-SigStatus $exe) -notin 'Valid') {
        Add-Finding Medium 'Service' "$($_.Name) ($($_.DisplayName))" "Unsigned service binary: $($_.PathName)"
    }
}

# WMI event subscriptions (fileless persistence)
Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer | ForEach-Object {
    Add-Finding High 'WMI persistence' $_.Name "Runs: $($_.CommandLineTemplate)"
}
Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer | ForEach-Object {
    Add-Finding High 'WMI persistence' $_.Name 'Runs an embedded script on a WMI event.'
}

# ---------------------------------------------------------------- 3. Processes & network
Write-Section '3. Running processes and network connections'
$procs = Get-CimInstance Win32_Process
$badPids = @{}
$selfPids = @($PID, (Get-CimInstance Win32_Process -Filter "ProcessId=$PID").ParentProcessId)
foreach ($p in $procs) {
    if (-not $p.ExecutablePath) { continue }
    if ($selfPids -contains $p.ProcessId) { continue }
    if ($p.CommandLine -match $script:LolbinRegex) {
        Add-Finding High 'Process' "$($p.Name) (PID $($p.ProcessId))" "Suspicious command line: $($p.CommandLine)"
        $badPids[[int]$p.ProcessId] = $p.Name
    } elseif ($p.ExecutablePath -match $script:RiskyPathRegex) {
        $sig = Get-SigStatus $p.ExecutablePath
        if ($sig -ne 'Valid') {
            Add-Finding High 'Process' "$($p.Name) (PID $($p.ProcessId))" "Unsigned program running from user-writable folder: $($p.ExecutablePath)"
            $badPids[[int]$p.ProcessId] = $p.Name
        }
    }
    # System process names running from the wrong place = classic masquerading
    if ($p.Name -match '^(?i)(svchost|lsass|csrss|winlogon|services|smss|explorer|dllhost|conhost|taskhostw|spoolsv)\.exe$' -and
        $p.ExecutablePath -notmatch '(?i)^C:\\Windows\\(System32|SysWOW64|explorer\.exe)') {
        Add-Finding High 'Masquerading' "$($p.Name) (PID $($p.ProcessId))" "Windows process name running from wrong location: $($p.ExecutablePath)"
        $badPids[[int]$p.ProcessId] = $p.Name
    }
}
Get-NetTCPConnection -State Established, Listen | Where-Object { $badPids.ContainsKey([int]$_.OwningProcess) } | ForEach-Object {
    Add-Finding High 'Network' "$($badPids[[int]$_.OwningProcess]) (PID $($_.OwningProcess))" "Flagged process has $($_.State) connection $($_.LocalAddress):$($_.LocalPort) -> $($_.RemoteAddress):$($_.RemotePort)"
}

# ---------------------------------------------------------------- 4. System settings
Write-Section '4. Hosts file, proxy, and security settings'
$hosts = Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" | Where-Object { $_ -match '^\s*[^#\s]' }
foreach ($line in $hosts) {
    if ($line -notmatch '^\s*(127\.0\.0\.1|::1|0\.0\.0\.0)\s+localhost\s*$') {
        $sev = if ($line -match '(?i)(microsoft|windowsupdate|google|bank|paypal|defender|symantec|norton|kaspersky|avast|malwarebytes)') { 'High' } else { 'Low' }
        Add-Finding $sev 'Hosts file' $line.Trim() 'Custom hosts entry. Redirects for AV/bank/update sites are a malware sign.'
    }
}
$inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
if ($inet.ProxyEnable -eq 1) { Add-Finding Medium 'Proxy' $inet.ProxyServer 'A system proxy is set. Fine if you set it; otherwise traffic may be intercepted.' }
if ($inet.AutoConfigURL)     { Add-Finding Medium 'Proxy' $inet.AutoConfigURL 'A proxy auto-config script is set.' }

$uac = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System'
if ($uac.EnableLUA -eq 0) { Add-Finding High 'UAC' 'UAC disabled' 'User Account Control is turned off.' }

$fw = Get-NetFirewallProfile | Where-Object { -not $_.Enabled }
foreach ($f in $fw) { Add-Finding Medium 'Firewall' "$($f.Name) profile off" 'Windows Firewall is disabled for this network profile.' }

# ---------------------------------------------------------------- 5. File sweep
Write-Section '5. File sweep'
$exeExt   = '(?i)\.(exe|dll|scr|com|pif|cpl|sys|msi|hta|vbs|vbe|js|jse|wsf|ps1|bat|cmd|lnk|jar)$'
$binExt   = '(?i)\.(exe|dll|scr|com|pif|cpl|sys)$'
$dblExt   = '(?i)\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|mp3|mp4|zip|rar)\.(exe|scr|com|pif|bat|cmd|vbs|js|hta|lnk)$'
$skipRoot = '(?i)^[A-Z]:\\(Windows\\(WinSxS|servicing|Installer|assembly)|System Volume Information)'

$badHashes = @{}
if ($BadHashFile -and (Test-Path $BadHashFile)) {
    Get-Content $BadHashFile | ForEach-Object { $h = $_.Trim().ToUpper(); if ($h -match '^[0-9A-F]{64}$') { $badHashes[$h] = $true } }
    Write-Host "  Loaded $($badHashes.Count) bad hashes."
}

if ($Mode -eq 'Full') {
    $roots = $drives
} else {
    $roots = @('C:\Users', "$env:ProgramData", "$env:SystemRoot\Temp")
}

$scanned = 0; $execCount = 0
foreach ($root in $roots) {
    Write-Host "  Sweeping $root ..."
    # Manual recursion so access-denied folders don't stop the walk.
    $stack = New-Object System.Collections.Stack
    $stack.Push($root)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        try { $entries = [System.IO.Directory]::EnumerateFileSystemEntries($dir) } catch { continue }
        try {
            foreach ($e in $entries) {
                $attr = [System.IO.File]::GetAttributes($e)
                if ($attr -band [System.IO.FileAttributes]::Directory) {
                    # Don't follow junctions/symlinks (avoids loops) and skip huge OS stores.
                    if (-not ($attr -band [System.IO.FileAttributes]::ReparsePoint) -and $e -notmatch $skipRoot) { $stack.Push($e) }
                    continue
                }
                $scanned++
                if ($scanned % 20000 -eq 0) { Write-Host "    ...$scanned files checked" -ForegroundColor DarkGray }
                if ($e -notmatch $exeExt) { continue }
                $execCount++

                # Windows' "Recent items" folder stores name.txt.lnk shortcuts by design.
                if ($e -match $dblExt -and $e -notmatch '(?i)\\Microsoft\\(Windows|Office)\\Recent\\') {
                    Add-Finding High 'Double extension' $e 'File pretends to be a document but is executable.'
                    continue
                }
                $hidden = ($attr -band [System.IO.FileAttributes]::Hidden) -and ($attr -band [System.IO.FileAttributes]::System)
                if ($hidden -and $e -match $binExt -and $e -match $script:RiskyPathRegex) {
                    Add-Finding High 'Hidden executable' $e 'Hidden+system executable in a user-writable folder.'
                    continue
                }
                if ($e -match $binExt -and $e -match $script:RiskyPathRegex) {
                    $sig = Get-SigStatus $e
                    if ($sig -eq 'HashMismatch') {
                        Add-Finding High 'Tampered file' $e 'Signature is broken: file was modified after signing.'
                    } elseif ($sig -ne 'Valid' -and $e -match '(?i)\\(Temp|Startup|Users\\Public|\$Recycle\.Bin)\\') {
                        # Build tools (Unity, compilers) drop lots of unsigned DLLs in Temp; programs matter more.
                        $sev = if ($e -match '(?i)\.dll$') { 'Low' } else { 'Medium' }
                        Add-Finding $sev 'Unsigned executable' $e "Unsigned ($sig) in a high-risk folder."
                    }
                }
                if ($badHashes.Count -gt 0) {
                    $h = (Get-FileHash -LiteralPath $e -Algorithm SHA256).Hash
                    if ($h -and $badHashes.ContainsKey($h)) { Add-Finding High 'Known bad hash' $e "SHA256 $h is on your bad-hash list." }
                }
            }
        } catch { continue }
    }
}
Write-Host "  Checked $scanned files ($execCount executable/script files)."

# ---------------------------------------------------------------- report
Write-Section 'Results'
$order = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
$sorted = $script:Findings | Sort-Object { $order[$_.Severity] }, Category
$counts = $script:Findings | Group-Object Severity | ForEach-Object { "$($_.Name): $($_.Count)" }
$elapsed = (Get-Date) - $started

if (-not (Test-Path $ReportFolder)) { New-Item -ItemType Directory -Path $ReportFolder | Out-Null }
$stamp = Get-Date -Format 'yyyy-MM-dd_HH-mm'
$htmlPath = Join-Path $ReportFolder "VirusCheck_$stamp.html"
$csvPath  = Join-Path $ReportFolder "VirusCheck_$stamp.csv"
$sorted | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

$enc = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }
$rows = foreach ($f in $sorted) {
    "<tr class='$($f.Severity)'><td>$($f.Severity)</td><td>$(& $enc $f.Category)</td><td>$(& $enc $f.Item)</td><td>$(& $enc $f.Detail)</td></tr>"
}
$html = @"
<!DOCTYPE html><html><head><meta charset='utf-8'><title>VirusChecker report $stamp</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;background:#f6f7f9;color:#222}
h1{margin-bottom:4px} .meta{color:#666;margin-bottom:16px}
table{border-collapse:collapse;width:100%;background:#fff}
td,th{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top;font-size:13px;word-break:break-all}
th{background:#333;color:#fff}
tr.High td:first-child{background:#e53935;color:#fff;font-weight:bold}
tr.Medium td:first-child{background:#fbc02d}
tr.Low td:first-child{background:#cfd8dc}
tr.Info td:first-child{background:#eceff1}
</style></head><body>
<h1>VirusChecker report</h1>
<div class='meta'>Computer: $env:COMPUTERNAME &middot; Mode: $Mode &middot; Admin: $isAdmin &middot; Started: $started &middot; Took: $([int]$elapsed.TotalMinutes) min &middot; Files checked: $scanned<br>
Findings &mdash; $($counts -join ' &middot; ')<br>
<b>High</b> = act on it. <b>Medium</b> = check whether you recognise it. <b>Low/Info</b> = usually fine.</div>
<table><tr><th>Severity</th><th>Category</th><th>Item</th><th>Detail</th></tr>
$($rows -join "`n")
</table></body></html>
"@
Set-Content -Path $htmlPath -Value $html -Encoding UTF8

$high = @($script:Findings | Where-Object Severity -eq 'High').Count
Write-Host ''
if ($high -gt 0) {
    Write-Host "  $high HIGH-severity finding(s). Review the report." -ForegroundColor Red
} elseif ($script:Findings.Count -gt 0) {
    Write-Host '  No high-severity findings. Review medium/low items to be sure.' -ForegroundColor Yellow
} else {
    Write-Host '  Clean: nothing suspicious found.' -ForegroundColor Green
}
Write-Host "  Counts: $($counts -join ', ')"
Write-Host "  Time: $([int]$elapsed.TotalMinutes) min"
Write-Host "  Report: $htmlPath"
Write-Host "  CSV:    $csvPath"
if (-not $NoOpen) { Start-Process $htmlPath }
