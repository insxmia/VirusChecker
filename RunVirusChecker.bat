@echo off
:: Double-click to run a FULL scan as Administrator.
:: Pass "quick" as an argument for a quick scan: RunVirusChecker.bat quick
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator rights...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    exit /b
)
set MODE=Full
if /i "%~1"=="quick" set MODE=Quick
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0src\VirusChecker.ps1" -Mode %MODE%
echo.
pause
