@echo off
REM CodeSentinel - Portable CLI launcher
REM Drop this .cmd file anywhere in your %%PATH%% and run `codesentinel`.
REM
REM Examples:
REM   codesentinel             Interactive REPL (like opencode)
REM   codesentinel scan .      Scan current directory
REM   codesentinel serve       Start dashboard
REM

setlocal enabledelayedexpansion

REM Try pip-installed version first
python -c "import codesentinel; exit(0)" 2>nul
if !errorlevel! equ 0 (
    python -m codesentinel %*
    exit /b !errorlevel!
)

REM Try running from the directory where this script lives
set "SCRIPT_DIR=%~dp0"
if exist "%SCRIPT_DIR%codesentinel\__main__.py" (
    python -m codesentinel %*
    exit /b !errorlevel!
)

REM Try current directory
if exist "%CD%\codesentinel\__main__.py" (
    python -m codesentinel %*
    exit /b !errorlevel!
)

echo [ERROR] CodeSentinel not found.
echo.
echo Install it:
echo   pip install -e C:\path\to\codesentinel
echo.
echo Or run from the project directory:
echo   cd C:\path\to\codesentinel
echo   codesentinel
pause
exit /b 1
