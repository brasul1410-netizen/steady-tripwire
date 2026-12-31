@echo off
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (python -I tripwire.py) else (py -3 -I tripwire.py)
pause
