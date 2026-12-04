# VirusChecker

A free malware checker for Windows 10/11, written in PowerShell. It runs a full Microsoft Defender scan of every drive, then does its own sweep for the stuff signature scanners tend to miss.

It also checks whether Defender has been turned off, and has a one-click button to turn it back on.

## What it checks

- **Defender full scan** of all drives, including USB drives, with definitions updated first
- **Startup and persistence:** Run keys, Startup folders, scheduled tasks, services, WMI subscriptions, Winlogon and IFEO hijacks
- **Running processes:** unsigned programs running from Temp/AppData, fake Windows processes running from the wrong folder, suspicious PowerShell/mshta/rundll32 commands, and their network connections
- **System settings:** hosts file, proxy, firewall, UAC, Defender exclusions
- **Every file on every drive:** fake document names like `invoice.pdf.exe`, hidden executables, unsigned programs in risky folders, and files whose signature has been tampered with
- **Your own hash list** (optional): pass `-BadHashFile hashes.txt` with one SHA256 per line

Nothing gets deleted. Defender quarantines what it detects like it normally does. Everything else just goes in the report for you to look at.

## How to use

1. Download the repo (Code > Download ZIP) and extract it.
2. Double-click `VirusChecker.bat` and click Yes on the admin prompt.
3. Pick **Quick scan** (5-15 min) or **FULL scan** (1-3+ hours).

You get an HTML report plus a CSV in the `Reports` folder.

| Severity | Meaning |
|---|---|
| High | Look at this |
| Medium | Check whether you recognize it |
| Low / Info | Usually fine |

### Defender turned off?

If the window says Defender is OFF, click **Force Defender back ON** and restart. If Windows blocks the change, use **Finish in Safe Mode**: the PC reboots into Safe Mode, applies the fix, and reboots back to normal. Afterwards, turn on Tamper Protection in Windows Security so nothing can switch Defender off again.

If you turned Defender off on purpose with a tool, that tool might switch it off again.

### Command line

```powershell
powershell -ExecutionPolicy Bypass -File .\src\VirusChecker.ps1 -Mode Full
powershell -ExecutionPolicy Bypass -File .\src\VirusChecker.ps1 -Mode Quick -SkipDefender
powershell -ExecutionPolicy Bypass -File .\src\RestoreDefender.ps1 -Uac
```

## Limitations

No scanner catches everything, and this one doesn't either. Known malware is caught by Defender's signatures, so if Defender is off, you only get the heuristic checks. Developer tools (Unity, compilers, etc.) leave unsigned DLLs in Temp, so expect some Low findings from those. If you think you're really infected, also get a second opinion from something like Malwarebytes or Microsoft Safety Scanner.

## Files

```
VirusChecker.bat          opens the window
RunVirusChecker.bat       full scan, no window
src/VirusChecker.ps1      the scanner
src/VirusCheckerGUI.ps1   the window
src/RestoreDefender.ps1   turns Defender / UAC back on
```

## License

MIT
