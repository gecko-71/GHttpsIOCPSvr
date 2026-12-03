@echo off
setlocal

set CONTAINER_NAME=gtermbox-server
set NEW_PASS=%~1
if "%NEW_PASS%"=="" set NEW_PASS=NoweHaslo123!

docker info >nul 2>&1
if errorlevel 1 (
    echo ERROR: Docker daemon is not running or docker CLI is unavailable.
    exit /b 1
)

docker container inspect %CONTAINER_NAME% >nul 2>&1
if errorlevel 1 (
    echo ERROR: Container %CONTAINER_NAME% is not running or does not exist. Start it first with start_gtermbox_docker.bat.
    exit /b 1
)

echo Setting password for user admin in container %CONTAINER_NAME%...
docker exec %CONTAINER_NAME% /opt/gtermbox/ManageUsers passwd admin "%NEW_PASS%"
if errorlevel 1 (
    echo ERROR: Failed to update admin password.
    exit /b 1
)

echo Admin password updated successfully.
exit /b 0
