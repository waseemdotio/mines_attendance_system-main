<?php
session_start();

// Logout ka waqt (system time) twofa_log.logout_at mein save karo - session khatam hone se PEHLE
if (is_file(__DIR__ . '/logout_log.php')) {
    require_once __DIR__ . '/db.php';
    require_once __DIR__ . '/logout_log.php';
    mark_logout_time($conn);
}

session_unset();
session_destroy();
header("Location: login.php");
exit;
?>
