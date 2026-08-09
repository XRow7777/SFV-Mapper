@echo off
cd /d "%~dp0"
pip install flask flask-cors >nul 2>&1
echo Starting SFV Mapper...
start /b python app.py
timeout /t 3 /nobreak >nul
start http://localhost:5000