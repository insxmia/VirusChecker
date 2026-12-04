@echo off
:: Double-click to open the VirusChecker window (asks for Administrator).
start "" powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0src\VirusCheckerGUI.ps1"
