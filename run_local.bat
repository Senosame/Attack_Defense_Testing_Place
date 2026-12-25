@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo [!] Chua co .venv. Hay chay:
  echo     python -m venv .venv
  echo     .venv\Scripts\python.exe -m pip install -r vuln-app\requirements.txt
  pause
  exit /b 1
)
.venv\Scripts\python.exe scripts\local_lab.py
echo.
pause
