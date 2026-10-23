@echo off
title AI Decoy Sentinel Dashboard
echo =====================================================================
echo       Starting AI Decoy Sentinel Web Dashboard (Streamlit)
echo =====================================================================
cd /d "%~dp0"
call .venv\Scripts\activate.bat
streamlit run dashboard\app.py
pause
