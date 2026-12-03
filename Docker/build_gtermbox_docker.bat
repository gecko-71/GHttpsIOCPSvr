@echo off
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build_gtermbox_docker.ps1" %*
exit /b %ERRORLEVEL%
