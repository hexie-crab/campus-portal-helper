@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
py -3 -I -c "import tkinter, sys; assert sys.version_info >= (3,11)" >nul 2>&1
if not errorlevel 1 (
  py -3 -I "%~dp0__main__.py"
  if errorlevel 1 pause
  exit /b
)
python -I -c "import tkinter, sys; assert sys.version_info >= (3,11)" >nul 2>&1
if not errorlevel 1 (
  python -I "%~dp0__main__.py"
  if errorlevel 1 pause
  exit /b
)
echo Please install Python 3.11 or newer with Tcl/Tk from https://www.python.org/downloads/windows/
echo Then run Install-Windows.cmd again.
pause
exit /b 1
