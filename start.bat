@echo off
chcp 65001 >nul
cd /d "%~dp0"
rem === Запуск системы NetGuard AI ===
rem Свои настройки (другой порт или пароль PostgreSQL) пишите в config.bat —
rem он не попадает в git, поэтому git pull их не затрёт. Пример — config.example.bat.
if exist config.bat call config.bat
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
rem Браузер открывается только когда сервис ответит на /health (ждём до 60 с)
start "" /b powershell -NoProfile -Command "for($i=0;$i -lt 60;$i++){try{Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 http://localhost:8000/health | Out-Null; Start-Process 'http://localhost:8000/'; break}catch{Start-Sleep -Seconds 1}}"
python -m uvicorn backend.main:app
pause
