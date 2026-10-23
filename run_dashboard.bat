@echo off
title AI Decoy Sentinel Dashboard
echo =====================================================================
echo       Starting AI Decoy Sentinel Web Dashboard (Streamlit)
echo =====================================================================
call .venv\Scripts\activate.bat
streamlit run dashboard\app.py
pause
