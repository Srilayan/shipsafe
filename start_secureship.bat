@echo off
title SecureShip Mission Control
cd /d "%~dp0"
echo Starting SecureShip Pre-Deployment Security Scanner...
"C:\Users\theva\AppData\Local\Python\pythoncore-3.15-64\python.exe" run.py --host 127.0.0.1 --port 8000 --open
pause
