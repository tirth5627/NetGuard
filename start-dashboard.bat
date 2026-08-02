@echo off
echo =============================================
echo   NetGuard Firewall - Dashboard Startup
echo =============================================
echo.
echo [*] Starting frontend dashboard on http://localhost:5173 ...
echo [*] Make sure the backend is running in another window first!
echo.
cd /d "%~dp0firewall-dashboard"
npm run dev
pause
