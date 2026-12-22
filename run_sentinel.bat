@echo off
cd /d "%~dp0"
echo Starting Sentinel FIS Flask API on http://127.0.0.1:5000 ...
start "Sentinel Flask API" cmd /k python backend\app.py
echo Starting Sentinel Dashboard Server on http://127.0.0.1:8080 ...
start "Sentinel Dashboard" cmd /k python -m http.server 8080 --bind 127.0.0.1
timeout /t 2 /nobreak >nul
start "" http://127.0.0.1:8080/dashboard/index.html
