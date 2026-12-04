@echo off
setlocal
if defined PYTHON (
    "%PYTHON%" "%~dp0src\build.py" %*
    exit /b
)
where py >nul 2>nul
if not errorlevel 1 (
    py -3 "%~dp0src\build.py" %*
    exit /b
)
python "%~dp0src\build.py" %*
exit /b
