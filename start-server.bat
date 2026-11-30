@echo off
title Neodym Local Website Server
echo Menjalankan website Neodym di http://localhost:8080/ ...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0serve.ps1" -Port 8080 -OpenBrowser
pause
