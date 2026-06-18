@echo off
chcp 65001 > nul
title Mamont FTP Scanner
color 0A

echo ================================================
echo       🐘 MAMONT FTP SCANNER
echo ================================================
echo.

:: Проверяем наличие go
where go >nul 2>nul
if %errorlevel% neq 0 (
    echo ❌ Go не найден! Установи Go: https://golang.org/dl/
    pause
    exit /b 1
)

:: Проверяем наличие main.go
if not exist main.go (
    echo ❌ Файл main.go не найден!
    echo 📄 Создай файл main.go с кодом сканера
    pause
    exit /b 1
)

:: Создаем папки
if not exist templates mkdir templates
if not exist static\css mkdir static\css
if not exist static\js mkdir static\js
if not exist reports mkdir reports

:: Проверяем go.mod
if not exist go.mod (
    echo ❌ Файл go.mod не найден!
    echo 📄 Создаю go.mod...
    (
        echo module mamont-ftp-scanner
        echo.
        echo go 1.21
        echo.
        echo require (
        echo     github.com/jlaffaye/ftp v0.2.0
        echo     github.com/pkg/sftp v1.13.6
        echo     golang.org/x/crypto v0.24.0
        echo )
    ) > go.mod
)

:: Скачиваем зависимости
echo 📦 Скачиваю зависимости...
go mod tidy
if %errorlevel% neq 0 (
    echo ❌ Ошибка при скачивании зависимостей!
    pause
    exit /b 1
)

:: Собираем проект
echo 🔨 Собираю проект...
go build -o ftp-scanner.exe main.go
if %errorlevel% neq 0 (
    echo ❌ Ошибка при сборке!
    pause
    exit /b 1
)

:: Проверяем HTML файлы
if not exist templates\index.html (
    echo ⚠️ templates\index.html не найден
)

if not exist static\css\style.css (
    echo ⚠️ static\css\style.css не найден
)

if not exist static\js\app.js (
    echo ⚠️ static\js\app.js не найден
)

:: Запускаем
echo.
echo ================================================
echo 🚀 ЗАПУСКАЮ MAMONT FTP SCANNER...
echo ================================================
echo.
echo 🌐 Открывается браузер...

:: Запускаем в фоне
start /b ftp-scanner.exe -web-port 8080

:: Ждем 3 секунды
timeout /t 3 /nobreak > nul 2>&1

:: Открываем браузер
start http://localhost:8080

echo.
echo ================================================
echo ✅ СКАНИРОВАНИЕ ЗАПУЩЕНО!
echo 🌐 Интерфейс: http://localhost:8080
echo ================================================
echo.
echo 🔴 ЧТОБЫ ОСТАНОВИТЬ - закрой окно консоли
echo.

pause