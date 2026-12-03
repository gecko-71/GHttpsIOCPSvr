@echo off
setlocal

set CONTAINER_NAME=gtermbox-server

docker info >nul 2>&1
if errorlevel 1 (
    echo ERROR: Docker daemon is not running or docker CLI is unavailable.
    exit /b 1
)

docker container inspect %CONTAINER_NAME% >nul 2>&1
if errorlevel 1 (
    echo Container %CONTAINER_NAME% is not running or does not exist.
    exit /b 0
)

echo Stopping %CONTAINER_NAME%...
docker stop %CONTAINER_NAME%
if errorlevel 1 (
    echo ERROR: Failed to stop container %CONTAINER_NAME%.
    exit /b 1
)

docker rm %CONTAINER_NAME% >nul 2>&1
echo Container %CONTAINER_NAME% stopped and removed.
exit /b 0
