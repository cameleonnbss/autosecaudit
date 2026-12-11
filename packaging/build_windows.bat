@echo off
REM Build dist\AutoSecAudit.exe from source (Windows, Python 3.10+).
setlocal
cd /d "%~dp0.."

where py >nul 2>nul
if %errorlevel%==0 (set PY=py) else (set PY=python)

%PY% -m pip install -r requirements.txt pyinstaller
if errorlevel 1 goto :error

%PY% -m PyInstaller packaging\autosecaudit.spec --clean --noconfirm
if errorlevel 1 goto :error

REM Smoke test: module inventory must work from the bundled config.
dist\AutoSecAudit.exe --list-modules >nul
if errorlevel 1 goto :error

echo.
echo Built dist\AutoSecAudit.exe
exit /b 0

:error
echo.
echo Build failed.
exit /b 1
