
@echo off

echo ==========================================
echo Daily Attendance Email Started
echo %date% %time%
echo ==========================================

"C:\xampp\php\php.exe" "C:\xampp\htdocs\mines_attendance_system-main\mail_daily_attendance.php" >> "C:\xampp\htdocs\mines_attendance_system-main\mail_daily_attendance.log" 2>&1

IF ERRORLEVEL 1 (
    echo Attendance execution FAILED!
) ELSE (
    echo Attendance email sent successfully!
)

echo Execution Finished: %date% %time%

pause
