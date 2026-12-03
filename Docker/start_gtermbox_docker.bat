@echo off
setlocal

set IMAGE_NAME=gtermbox-server:latest
set CONTAINER_NAME=gtermbox-server
set HOST_PORT=8443

docker info >nul 2>&1
if errorlevel 1 (
    echo ERROR: Docker daemon is not running or docker CLI is unavailable.
    exit /b 1
)

docker image inspect %IMAGE_NAME% >nul 2>&1
if errorlevel 1 (
    echo ERROR: Docker image %IMAGE_NAME% not found. Run build_gtermbox_docker.bat first.
    exit /b 1
)

docker rm -f %CONTAINER_NAME% >nul 2>&1

echo Starting %CONTAINER_NAME% on port %HOST_PORT% (TCP/UDP)...
docker run -d -i --name %CONTAINER_NAME% -p %HOST_PORT%:8443/tcp -p %HOST_PORT%:8443/udp %IMAGE_NAME%
if errorlevel 1 (
    echo ERROR: Failed to start container %CONTAINER_NAME%.
    exit /b 1
)

echo Container %CONTAINER_NAME% started successfully.
docker ps --filter "name=^/%CONTAINER_NAME%$" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
exit /b 0
