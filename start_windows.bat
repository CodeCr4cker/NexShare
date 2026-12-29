@echo off
rem Copyright (c) 2026 NexShare. All rights reserved.
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (python server.py %*) else (py server.py %*)
pause
