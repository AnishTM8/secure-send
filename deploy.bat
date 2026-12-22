@echo off
cd /d "%~dp0"

echo === Building Next.js app ===
call npm run build || goto :error

echo.
echo === Running API & E2E tests ===
call npm test || goto :error

echo.
set /p "msg=Enter commit message: "
if "%msg%"=="" set "msg=Update and deploy"

echo.
echo === Committing and pushing to GitHub (triggers Cloudflare deploy) ===
git add . || goto :error
git commit -m "%msg%" || goto :error
git push origin main || goto :error

echo.
echo === Pushed! Check Cloudflare Deployments to watch it go live. ===
pause
exit /b 0

:error
echo.
echo === Something failed. Deploy aborted. Check the output above. ===
pause
exit /b 1