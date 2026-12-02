@echo off
rem Скопируйте этот файл как config.bat и укажите свои данные PostgreSQL.
rem Формат: postgresql://ЛОГИН:ПАРОЛЬ@localhost:ПОРТ/traffic_db
set "DATABASE_URL=postgresql://postgres:postgres@localhost:5433/traffic_db"
