<?php
/**
 * logout_log.php
 * Logout ka waqt (system / server ki ghari) `twofa_log.logout_at` mein save karta hai.
 *
 * logout.php mein session_destroy() se PEHLE ye teen lines lagayen:
 *     require_once __DIR__ . '/db.php';
 *     require_once __DIR__ . '/logout_log.php';
 *     mark_logout_time($conn);
 */
if (!defined('TWOFA_TZ')) { define('TWOFA_TZ', 'Asia/Karachi'); }   // login.php wala hi timezone

function mark_logout_time($conn): void {
    if (session_status() !== PHP_SESSION_ACTIVE) { session_start(); }
    try {
        // logout_at column nahi to bana do
        $c = $conn->query("SHOW COLUMNS FROM twofa_log LIKE 'logout_at'");
        if ($c && $c->num_rows === 0) { $conn->query("ALTER TABLE twofa_log ADD COLUMN logout_at DATETIME NULL AFTER login_at"); }

        $now   = (new DateTime('now', new DateTimeZone(TWOFA_TZ)))->format('Y-m-d H:i:s');
        $logId = (int)($_SESSION['twofa_log_id'] ?? 0);
        $dev   = (string)($_SESSION['device_user_id'] ?? '');
        $done  = false;

        // 1) isi login ki row (jo 2FA ke waqt bani thi)
        if ($logId > 0) {
            $st = $conn->prepare("UPDATE twofa_log SET logout_at = ? WHERE id = ? AND logout_at IS NULL");
            $st->bind_param('si', $now, $logId);
            $st->execute();
            $done = $st->affected_rows > 0;
            $st->close();
        }
        // 2) na mile to is user ki aakhri khuli hui login row
        if (!$done && $dev !== '') {
            $st = $conn->prepare("UPDATE twofa_log SET logout_at = ? WHERE device_user_id = ? AND login_at IS NOT NULL AND logout_at IS NULL ORDER BY id DESC LIMIT 1");
            $st->bind_param('ss', $now, $dev);
            $st->execute();
            $st->close();
        }
    } catch (Throwable $e) {
        error_log('logout_log.php: ' . $e->getMessage());   // logout kabhi is wajah se nahi rukta
    }
}
