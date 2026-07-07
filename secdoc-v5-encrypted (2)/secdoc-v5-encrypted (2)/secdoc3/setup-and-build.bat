@echo off
title SecDoc — Setup and Build
color 0A
echo.
echo  ===================================================
echo    SecDoc — Secure Document Vault
echo    Setup and Build Script
echo  ===================================================
echo.

:: Check Node.js
where node >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Node.js not found!
    echo.
    echo Install it first:
    echo   winget install OpenJS.NodeJS.LTS
    echo.
    echo Then re-run this script.
    pause
    exit /b 1
)

for /f "tokens=*" %%v in ('node --version') do set NODEVERSION=%%v
echo [OK] Node.js found: %NODEVERSION%
echo.

:: Install deps
echo [1/3] Installing dependencies (Electron + speakeasy)...
call npm install
if %errorlevel% neq 0 (
    echo [ERROR] npm install failed. Check internet connection.
    pause
    exit /b 1
)
echo [OK] Dependencies installed.
echo.

:: Ask user what to do
echo What do you want to do?
echo.
echo   [1] Run app now (development mode, with DevTools)
echo   [2] Build .exe installer
echo   [3] Both — run first, then build
echo.
set /p CHOICE="Enter 1, 2 or 3: "

if "%CHOICE%"=="1" goto :RUN
if "%CHOICE%"=="2" goto :BUILD
if "%CHOICE%"=="3" goto :RUN_THEN_BUILD

:RUN
echo.
echo [2/3] Starting SecDoc in dev mode...
echo       Close the app window when done testing.
echo.
call npm run dev
goto :END

:BUILD
echo.
echo [2/3] Building .exe installer...
call npm run build
if %errorlevel% neq 0 (
    echo [ERROR] Build failed. See error above.
    pause
    exit /b 1
)
echo.
echo [3/3] Done!
echo.
echo Output:
for %%f in (dist\*.exe) do echo   %%f
echo.
echo Double-click the .exe to install SecDoc.
goto :END

:RUN_THEN_BUILD
echo.
echo [2/3] Starting SecDoc in dev mode...
echo       CLOSE THE APP WINDOW when done testing to continue to build.
call npm run dev
echo.
echo [3/3] Building .exe installer...
call npm run build
if %errorlevel% neq 0 (
    echo [ERROR] Build failed.
    pause
    exit /b 1
)
for %%f in (dist\*.exe) do echo   Output: %%f

:END
echo.
pause
