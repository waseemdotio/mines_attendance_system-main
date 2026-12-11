@echo off
title Mobile Camera Setup
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

set "XAMPP=C:\xampp"
if exist "%XAMPP%\apache\bin\httpd.exe" goto havexampp
set /p "XAMPP=XAMPP folder ka path likhein (misal D:\xampp): "
if not exist "%XAMPP%\apache\bin\httpd.exe" goto noxampp
:havexampp

set "APP=%XAMPP%\htdocs\mines_attendance_system-main"
if not exist "%APP%\db.php" goto noapp
if not exist "%~dp0reset_password.php" goto nofile

echo [1/3] File copy ho rahi hai (purani file ka backup banega)...
if /i "%~dp0"=="%APP%\" goto copied
if exist "%APP%\reset_password.php" copy /y "%APP%\reset_password.php" "%APP%\reset_password_backup_%RANDOM%.bak" >nul
copy /y "%~dp0reset_password.php" "%APP%\reset_password.php" >nul
if errorlevel 1 goto copyfail
:copied

echo [2/3] Firewall mein Apache ko local Wi-Fi ke liye allow kar rahe hain...
netsh advfirewall firewall delete rule name=all dir=in program="%XAMPP%\apache\bin\httpd.exe" >nul 2>&1
netsh advfirewall firewall delete rule name="XAMPP Apache Mobile Camera" >nul 2>&1
netsh advfirewall firewall add rule name="XAMPP Apache Mobile Camera" dir=in action=allow protocol=TCP localport=80 remoteip=localsubnet profile=any
if errorlevel 1 goto fwfail

echo [3/3] Apache check ho raha hai...
tasklist /fi "imagename eq httpd.exe" | find /i "httpd.exe" >nul
if not errorlevel 1 goto running
start "Apache" /min /d "%XAMPP%" "%XAMPP%\apache_start.bat"
timeout /t 5 >nul
:running

echo.
echo Setting mukammal. Phone aur computer ek hi Wi-Fi par rakhein.
start "" "http://localhost/mines_attendance_system-main/reset_password.php"
pause
exit /b

:noxampp
echo XAMPP nahi mila. Path check karein.
pause
exit /b 1
:noapp
echo Ye folder nahi mila: %APP%
pause
exit /b 1
:nofile
echo reset_password.php is file ke saath nahi mili. Pehle ZIP ko Extract All karein.
pause
exit /b 1
:copyfail
echo File copy nahi ho saki.
pause
exit /b 1
:fwfail
echo Firewall setting nahi ho saki.
pause
exit /b 1
