@echo off
title AI Decoy Sentinel Monitor
echo =====================================================================
echo       Starting Real-Time System Sentinel & Ransomware Detector
echo =====================================================================
cd /d "%~dp0"
call .venv\Scripts\activate.bat
python main.py --monitor
pause
