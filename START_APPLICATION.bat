@echo off
setlocal
cd /d "%~dp0"
echo.
echo ================================================================
echo   AEGIS AI SECURITY OPS - local defensive demonstration
echo   Developed by Mohammad Tashfeen
echo ================================================================
where py >nul 2>nul
if errorlevel 1 (set PYTHON=python) else (set PYTHON=py -3.12)
if not exist ".venv\Scripts\python.exe" (
  echo [1/4] Creating isolated Python environment...
  %PYTHON% -m venv .venv
  if errorlevel 1 goto :error
)
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
if errorlevel 1 goto :error
echo [2/4] Installing project dependencies...
python -m pip install -r requirements.txt
if errorlevel 1 goto :error
if not exist "models\metadata.json" (
  echo [3/4] Training models on the included NSL-KDD files...
  python scripts\train_models.py
  if errorlevel 1 goto :error
)
if not exist "instance\security.db" (
  echo [4/4] Creating the local demo event database...
  python scripts\seed_demo.py
  if errorlevel 1 goto :error
)
echo.
echo Application is starting at http://127.0.0.1:5000
echo Choose Continue as Guest. Press Ctrl+C in this window to stop.
start "Aegis AI Security Ops" http://127.0.0.1:5000
python app.py
goto :eof
:error
echo.
echo Startup failed. Review the message above and the Troubleshooting section in README.md.
pause
exit /b 1
