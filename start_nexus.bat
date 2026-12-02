@echo off
title NEXUS-NDR Launcher
cd /d "%~dp0"
echo Starting NEXUS-NDR FastAPI Backend (http://127.0.0.1:8000)...
start "NEXUS-NDR Backend" cmd /k "set PYTHONPATH=backend && backend\venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload"
echo Starting NEXUS-NDR Frontend (http://localhost:5173)...
start "NEXUS-NDR Frontend" cmd /k "cd frontend && npm run dev"
timeout /t 4 /nobreak >nul
start http://localhost:5173
