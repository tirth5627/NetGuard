@echo off
echo =============================================
echo   NetGuard Firewall - Backend Startup
echo   Must run as ADMINISTRATOR!
echo =============================================
echo.

REM Add MinGW to PATH just in case DLLs are needed
set "PATH=C:\msys64\mingw64\bin;%PATH%"

echo [*] Starting backend...
echo [*] WebSocket: ws://localhost:8080/ws
echo [*] API:       http://localhost:8080/api/stats
echo.
"C:\cargo-target\debug\firewall-backend.exe"
pause
