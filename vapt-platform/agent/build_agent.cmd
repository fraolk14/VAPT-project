@echo off
setlocal
rem Builds the Windows agent into backend\bin\vap-agent.exe, the file the console serves to endpoints.
rem Run it whenever anything under agent\ changes, commit the new .exe, and rebuild the API image:
rem the console warns on its Agents page when the .exe it serves is too old for its setup.

cd /d "%~dp0"
set "GO=go"
where go >nul 2>nul || set "GO=C:\Program Files\Go\bin\go.exe"

echo Building vap-agent.exe...
set "GOOS=windows"
set "GOARCH=amd64"
set "CGO_ENABLED=0"
"%GO%" build -trimpath -ldflags="-s -w" -o "..\backend\bin\vap-agent.exe" .\cmd\vap-agent
if errorlevel 1 (
    echo ERROR: the agent did not build.
    exit /b 1
)

echo.
echo Built ..\backend\bin\vap-agent.exe
"..\backend\bin\vap-agent.exe" version
echo.
echo Next: commit backend\bin\vap-agent.exe and rebuild the API image (docker compose build api).
echo Code signing for production: signtool.exe sign /fd SHA256 /a /tr http://timestamp.digicert.com ..\backend\bin\vap-agent.exe
