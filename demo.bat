@echo off
chcp 65001 >nul
cd /d "%~dp0"
rem === Симулятор трафика: шлёт потоки CIC-IDS2018 в запущенный сервис ===
rem Пример с параметрами: demo.bat --rate 5 --attack-share 0.3
if exist .venv\Scripts\activate.bat call .venv\Scripts\activate.bat
python simulator\replay.py %*
pause
