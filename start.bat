@echo off
chcp 65001 >nul
cd /d "%~dp0"
rem === Запуск системы NetGuard AI ===
rem Если пароль от PostgreSQL другой — поменяйте его в строке ниже (после postgres:).
if "%DATABASE_URL%"=="" set "DATABASE_URL=postgresql://postgres:postgres@localhost:5432/traffic_db"

if exist .venv\Scripts\activate.bat call .venv\Scripts\activate.bat

echo Подготовка базы данных...
python -m data.database
if errorlevel 1 (
  echo.
  echo База недоступна — система запустится без сохранения аномалий.
  set "DATABASE_URL="
)

echo Запуск сервиса: http://localhost:8000/
start "" http://localhost:8000/
python -m uvicorn backend.main:app
pause
