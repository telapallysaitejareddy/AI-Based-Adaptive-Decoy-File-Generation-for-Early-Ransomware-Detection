@echo off
title AI Decoy Ransomware Attack Simulator
echo =====================================================================
echo       Running AI Decoy Ransomware Interception Simulation
echo =====================================================================
cd /d "%~dp0"
call .venv\Scripts\activate.bat
python test_environment\simulate_ransomware.py --scenario encryption
echo.
pause
