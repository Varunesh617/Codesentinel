@echo off
REM ============================================================
REM CodeSentinel Install Helper — Run this once as Administrator
REM ============================================================
set "SCRIPTS_DIR=%APPDATA%\Python\Python314\Scripts"
set "PROJECT_DIR=%~dp0"

echo Installing CodeSentinel...
pip install -e "%PROJECT_DIR%\[web]" --quiet
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Installation failed
    pause
    exit /b 1
)

echo Adding to PATH...
for /f "tokens=2*" %%a in ('reg query "HKCU\Environment" /v Path 2^>nul') do set "CURRENT_PATH=%%b"
if "%CURRENT_PATH%"=="" set "CURRENT_PATH=%PATH%"

if not "%CURRENT_PATH:Python314\Scripts=%"=="%CURRENT_PATH%" (
    echo Scripts dir already in PATH
) else (
    setx PATH "%SCRIPTS_DIR%;%CURRENT_PATH%" >nul
)

if not "%CURRENT_PATH:%~dp0=%"=="%CURRENT_PATH%" (
    echo Project dir already in PATH
) else (
    setx PATH "%PROJECT_DIR%;%CURRENT_PATH%" >nul
)

echo.
echo ============================================================
echo  CodeSentinel is installed!
echo ============================================================
echo.
echo Usage:
echo   codesentinel              Open interactive REPL
echo   codesentinel scan .       Scan current directory
echo   codesentinel serve        Start dashboard
echo.
echo NOTE: Restart your terminal for PATH changes to take effect.
echo.
pause
