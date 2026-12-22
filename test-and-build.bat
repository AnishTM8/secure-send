@echo off
cd /d "%~dp0"
echo === Building Next.js app ===
call npm run build || goto :error

echo.
echo === Running API & E2E tests ===
call npm test || goto :error

echo.
echo === All builds and tests passed! ===
pause
exit /b 0

:error
echo.
echo === Something failed. Check the output above. ===
pause
exit /b 1