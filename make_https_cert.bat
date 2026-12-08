@echo off
REM make_https_cert.bat
REM XAMPP ke Apache ke liye HTTPS certificate banata hai jo aap ke computer ke IP ke liye ho,
REM taake phone par  https://192.168.x.x/...  khul sake (aur GPS location chale).
REM
REM Istemal:  is file par double-click karein (IP 192.168.3.141 ke liye), ya command mein:
REM           make_https_cert.bat 192.168.1.20
REM Phir XAMPP Control Panel mein Apache ko Stop aur dobara Start karein.

set IP=%1
if "%IP%"=="" set IP=192.168.3.141
set XAMPP=C:\xampp

if not exist "%XAMPP%\apache\bin\openssl.exe" (
  echo XAMPP "%XAMPP%" par nahi mila. Is file mein XAMPP ka raasta theek karein.
  pause
  exit /b 1
)

cd /d "%XAMPP%\apache"

REM purani files ka backup
if exist conf\ssl.crt\server.crt copy /y conf\ssl.crt\server.crt conf\ssl.crt\server.crt.bak >nul
if exist conf\ssl.key\server.key copy /y conf\ssl.key\server.key conf\ssl.key\server.key.bak >nul

set OPENSSL_CONF=%XAMPP%\apache\conf\openssl.cnf
bin\openssl req -x509 -nodes -days 825 -newkey rsa:2048 ^
  -keyout conf\ssl.key\server.key -out conf\ssl.crt\server.crt ^
  -subj "/CN=%IP%" -addext "subjectAltName=IP:%IP%,DNS:localhost"

if errorlevel 1 (
  echo.
  echo Certificate nahi ban saka. Purani files wapas rakhi gayi hain ^(.bak^).
  pause
  exit /b 1
)

echo.
echo Certificate ban gaya: %IP%
echo Ab XAMPP Control Panel mein Apache ko Stop karke dobara Start karein.
echo Phir phone par kholein:  https://%IP%/mines_attendance_system-main/
echo Pehli dafa warning aaye to "Advanced" - "Proceed" dabayein.
pause
