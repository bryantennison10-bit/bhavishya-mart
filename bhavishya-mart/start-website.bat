@echo off
cd /d "%~dp0"
echo Starting Bhavishya Mart website. Keep this window open. Press Ctrl+C to stop.
start "" cmd /c "timeout /t 2 >nul & start http://127.0.0.1:8000"
python -m http.server 8000 || py -m http.server 8000
pause
