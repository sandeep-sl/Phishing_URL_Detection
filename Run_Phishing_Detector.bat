@echo off
title PhishShield AI — Phishing URL Detection Server
cd /d "%~dp0"
echo ================================================================
echo   Starting PhishShield AI Dashboard...
echo   Browser will open automatically at http://127.0.0.1:5000
echo   Keep this window open while using the dashboard.
echo ================================================================
start "" /b cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:5000"
python app.py
pause
