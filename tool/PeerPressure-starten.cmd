@echo off
rem Startet das PeerPressure Mess-Tool.
rem -ExecutionPolicy Bypass gilt NUR fuer diesen einen Aufruf, deine Windows-Einstellungen bleiben unveraendert.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0PeerPressure.ps1" %*
pause
