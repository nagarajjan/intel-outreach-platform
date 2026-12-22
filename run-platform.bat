@echo off
setlocal enabledelayedexpansion

set "ROOT_DIR=%~dp0"
set "BACKEND_DIR=%ROOT_DIR%backend"
set "FRONTEND_DIR=%ROOT_DIR%frontend"
set "PYTHON_EXE=%BACKEND_DIR%\.venv\Scripts\python.exe"
set "PYTEST_EXE=%BACKEND_DIR%\.venv\Scripts\pytest.exe"

cd /d "%ROOT_DIR%"

if /I "%~1"=="docker" goto :DOCKER_UP
if /I "%~1"=="docker-n8n" goto :DOCKER_N8N
if /I "%~1"=="local" goto :LOCAL_DEV
if /I "%~1"=="reseed" goto :LOCAL_RESEED
if /I "%~1"=="test" goto :RUN_TESTS
if /I "%~1"=="stop" goto :DOCKER_STOP
if /I "%~1"=="reset" goto :DOCKER_RESET

:MENU
cls
echo ============================================================================
echo  Antigravity Intelligence ^& Outreach Platform - Unified Runner
echo ============================================================================
echo   1. Start Full Stack with Docker      (Postgres+pgvector, Redis, API, Web)
echo   2. Start Full Stack with Docker + n8n
echo   3. Start Local Dev (No Docker)       (SQLite + Python .venv + Next.js)
echo   4. Reseed Local DB ^& Start Local Dev (Clean local_dev.db)
echo   5. Run All Automated Tests           (pytest -v + TypeScript tsc)
echo   6. Stop Docker Containers
echo   7. Reset Docker Volume ^& Rebuild     (docker compose down -v ^& up)
echo   0. Exit
echo ============================================================================
set /p "CHOICE=Select an option [1-7, 0]: "

if "%CHOICE%"=="1" goto :DOCKER_UP
if "%CHOICE%"=="2" goto :DOCKER_N8N
if "%CHOICE%"=="3" goto :LOCAL_DEV
if "%CHOICE%"=="4" goto :LOCAL_RESEED
if "%CHOICE%"=="5" goto :RUN_TESTS
if "%CHOICE%"=="6" goto :DOCKER_STOP
if "%CHOICE%"=="7" goto :DOCKER_RESET
if "%CHOICE%"=="0" exit /b 0
echo Invalid selection.
pause
goto :MENU

:DOCKER_UP
echo [INFO] Building and starting Docker Compose stack...
if not exist "%ROOT_DIR%.env" (
    if exist "%ROOT_DIR%.env.example" copy /y "%ROOT_DIR%.env.example" "%ROOT_DIR%.env" >nul
)
docker compose up --build -d
if errorlevel 1 goto :FAIL
echo.
echo [INFO] Container status:
docker compose ps
echo.
echo ============================================================================
echo  Docker Stack Running!
echo   - Web UI Login : http://localhost:3555/login
echo   - Swagger Docs : http://127.0.0.1:8555/docs
echo   - Health Check : http://127.0.0.1:8555/health
echo   - Check Seeder : docker compose logs worker
echo ============================================================================
if "%~1"=="" pause
exit /b 0

:DOCKER_N8N
echo [INFO] Building and starting Docker Compose stack with n8n...
if not exist "%ROOT_DIR%.env" (
    if exist "%ROOT_DIR%.env.example" copy /y "%ROOT_DIR%.env.example" "%ROOT_DIR%.env" >nul
)
docker compose --profile n8n up --build -d
if errorlevel 1 goto :FAIL
docker compose ps
echo.
echo ============================================================================
echo  Docker Stack + n8n Running!
echo   - Web UI Login : http://localhost:3555/login
echo   - Swagger Docs : http://127.0.0.1:8555/docs
echo   - n8n UI       : http://localhost:5678
echo ============================================================================
if "%~1"=="" pause
exit /b 0

:LOCAL_RESEED
if exist "%BACKEND_DIR%\local_dev.db" (
    echo [INFO] Removing local_dev.db for clean reseed...
    del /f /q "%BACKEND_DIR%\local_dev.db"
)

:LOCAL_DEV
echo [INFO] Checking ports 8555 and 3555...
netstat -ano | findstr /R ":8555 .*LISTENING :3555 .*LISTENING" >nul 2>&1
if not errorlevel 1 (
    echo [WARN] Port 8555 or 3555 is currently in use ^(likely Docker stack already running^).
    where docker >nul 2>&1
    if not errorlevel 1 (
        echo [INFO] Stopping this project's Docker containers so local dev can bind 8555/3555...
        docker compose --profile n8n --profile ollama down >nul 2>&1
    )
    timeout /t 2 /nobreak >nul
    netstat -ano | findstr /R ":8555 .*LISTENING :3555 .*LISTENING" >nul 2>&1
    if not errorlevel 1 (
        echo [ERROR] Port 8555 or 3555 is still occupied by a non-Docker process:
        netstat -ano | findstr /R ":8555 .*LISTENING :3555 .*LISTENING"
        echo Close the existing backend/frontend terminal or run 'run-platform.bat docker' instead.
        goto :FAIL
    )
)
call :ENSURE_VENV
if errorlevel 1 goto :FAIL

if not exist "%BACKEND_DIR%\local_dev.db" (
    echo [INFO] Seeding local SQLite database ^(local_dev.db^)...
    pushd "%BACKEND_DIR%"
    set "DATABASE_URL=sqlite+aiosqlite:///./local_dev.db"
    set "LITELLM_LOCAL_MODEL_COST_MAP=True"
    "%PYTHON_EXE%" -m seeds.seed_data
    set "SEED_ERR=!errorlevel!"
    popd
    if not "!SEED_ERR!"=="0" goto :FAIL
)

if not exist "%FRONTEND_DIR%\node_modules" (
    echo [INFO] Installing frontend npm dependencies...
    pushd "%FRONTEND_DIR%"
    call npm install
    set "NPM_ERR=!errorlevel!"
    popd
    if not "!NPM_ERR!"=="0" goto :FAIL
)

echo [INFO] Starting FastAPI Backend on http://127.0.0.1:8555 ...
start "Antigravity Backend (8555)" /D "%BACKEND_DIR%" cmd /k "set DATABASE_URL=sqlite+aiosqlite:///./local_dev.db && set LITELLM_LOCAL_MODEL_COST_MAP=True && .venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8555"

echo [INFO] Starting Next.js Frontend on http://localhost:3555 ...
start "Antigravity Frontend (3555)" /D "%FRONTEND_DIR%" cmd /k "npm run dev"

echo.
echo ============================================================================
echo  Local Dev Terminals Launched!
echo   - Web UI Login : http://localhost:3555/login
echo   - Swagger Docs : http://127.0.0.1:8555/docs
echo ============================================================================
if "%~1"=="" pause
exit /b 0

:RUN_TESTS
call :ENSURE_VENV
if errorlevel 1 goto :FAIL

echo [INFO] Running Frontend TypeScript check (tsc --noEmit)...
pushd "%FRONTEND_DIR%"
if not exist "%FRONTEND_DIR%\node_modules" call npm install
call npx tsc --noEmit
set "TSC_ERR=!errorlevel!"
popd
if not "!TSC_ERR!"=="0" goto :FAIL

echo [INFO] Running Backend Pytest integration suite...
pushd "%BACKEND_DIR%"
"%PYTEST_EXE%" -v
set "TEST_ERR=!errorlevel!"
popd
if not "!TEST_ERR!"=="0" goto :FAIL

echo.
echo [SUCCESS] All TypeScript and Pytest checks passed!
if "%~1"=="" pause
exit /b 0

:DOCKER_STOP
echo [INFO] Stopping Docker Compose containers...
docker compose --profile n8n --profile ollama down
if "%~1"=="" pause
exit /b 0

:DOCKER_RESET
echo [INFO] Resetting Docker containers and pgdata volume, then rebuilding...
docker compose --profile n8n --profile ollama down -v
docker compose up --build -d
if errorlevel 1 goto :FAIL
docker compose logs worker
if "%~1"=="" pause
exit /b 0

:ENSURE_VENV
if not exist "%PYTHON_EXE%" (
    echo [INFO] Creating Python virtual environment and installing backend dependencies...
    pushd "%BACKEND_DIR%"
    python -m venv .venv
    "%PYTHON_EXE%" -m pip install --upgrade pip
    "%PYTHON_EXE%" -m pip install -r requirements.txt
    set "VENV_ERR=!errorlevel!"
    popd
    exit /b !VENV_ERR!
)
exit /b 0

:FAIL
echo.
echo [ERROR] Command failed with exit code %errorlevel%.
if "%~1"=="" pause
exit /b 1
