@echo off
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (python dragon_share_server.py %*) else (py dragon_share_server.py %*)
pause
