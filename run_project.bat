
@echo off
title AI Decoy System Launcher
cd /d "C:\Users\saite\AI-Decoy-System"

if not exist "venv\Scripts\python.exe" (
    echo ERROR: Virtual environment not found.
    echo Create it and install project requirements first.
    pause
    exit /b 1
)

echo ==========================================
echo   AI DECOY RANSOMWARE DETECTION SYSTEM
echo ==========================================
echo.

echo [1/5] Opening Administrator access monitor...
powershell -NoProfile -Command "Start-Process -FilePath 'cmd.exe' -Verb RunAs -ArgumentList '/k cd /d C:\Users\saite\AI-Decoy-System ^& call venv\Scripts\activate.bat ^& python monitoring\access_monitor.py'"

echo [2/5] Opening filesystem monitor...
start "Filesystem Monitor" cmd /k "cd /d C:\Users\saite\AI-Decoy-System && call venv\Scripts\activate.bat && python monitoring\file_monitor.py"

timeout /t 2 /nobreak >nul

echo [3/5] Generating decoy files...
start "Decoy Generator" cmd /k "cd /d C:\Users\saite\AI-Decoy-System && call venv\Scripts\activate.bat && python decoy\decoy_generator.py"

echo [4/5] Starting AI anomaly analysis...
start "AI Analysis" cmd /k "cd /d C:\Users\saite\AI-Decoy-System && call venv\Scripts\activate.bat && python ai\behavior_learning.py"

echo [5/5] Starting Streamlit dashboard...
start "AI Decoy Dashboard" cmd /k "cd /d C:\Users\saite\AI-Decoy-System && call venv\Scripts\activate.bat && streamlit run dashboard\app.py"

echo.
echo All launch commands have been issued.
echo Check each CMD window for errors.
echo Dashboard: http://localhost:8501
pause
