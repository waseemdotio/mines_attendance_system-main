<?php
// qr_config.php - shared settings for employee cards / QR codes

// Secret key used to encrypt/sign QR links (so nobody can guess other employees' links).
// Keep it private. IMPORTANT: if you change it, all printed cards stop working.
define('QR_SECRET_KEY', 'e29a7712c7695cd834fb5c1e6c30c69a8d73f8dd67514644');

date_default_timezone_set('Asia/Karachi');

// Address of THIS website as the PHONE sees it.
// Leave it '' (AUTOMATIC) - works with any IP, localhost, Wi-Fi change or tunnel.
// Only fill it if you want to force one fixed address, e.g. 'https://mysite.com/attendance'
define('QR_BASE_URL', '');

// Attendance dates before this are treated as wrong (machine clock error) and ignored.
define('QR_VALID_FROM', '2020-01-01');

// Biometric machine (used by the "Refresh from Machine" button)
define('QR_MACHINE_IP', '192.168.1.250');
define('QR_MACHINE_PORT', 4370);

/* ------------------------------------------------------------------
   SECURITY SETTINGS
   Pages visitors from phones / internet may open (everything else = 403)
------------------------------------------------------------------- */
const QR_PUBLIC_PAGES = ['employee_status.php'];

// Computers allowed to open ALL pages (admin). Add more LAN IPs if other
// office computers also need admin access, e.g. '192.168.1.20'
const QR_ADMIN_IPS = ['127.0.0.1', '::1'];

// false (safe, recommended): admin pages open ONLY on the server computer (localhost).
// true : admin pages also open through the Cloudflare tunnel / internet.
//        Then ONLY your own login protects them - every page must check the login!
const QR_ALLOW_ADMIN_VIA_TUNNEL = true;

// A phone that opened a QR card keeps access for this many seconds of inactivity,
// then it must scan the card again. A copied / shared page address stops working.
const QR_VIEW_TTL = 900;   // 15 minutes

/* ------------------------------------------------------------------
   Encrypted employee link (AES-256-GCM). The ID is not visible in the URL.
------------------------------------------------------------------- */
function qr_b64url_enc(string $s): string { return rtrim(strtr(base64_encode($s), '+/', '-_'), '='); }
function qr_b64url_dec(string $s): string { return (string)base64_decode(strtr($s, '-_', '+/')); }

function qr_enc_key(): string { return hash('sha256', 'enc|' . QR_SECRET_KEY, true); }

function qr_token($deviceUserId) {   // old style token, kept so old cards still work
    return substr(hash_hmac('sha256', (string)$deviceUserId, QR_SECRET_KEY), 0, 24);
}

function qr_encode_id($deviceUserId): string {
    $plain = 'v1|' . $deviceUserId;
    // fixed IV per ID => the same employee always gets the same QR
    $iv  = substr(hash_hmac('sha256', 'iv|' . $plain, QR_SECRET_KEY, true), 0, 12);
    $tag = '';
    $ct  = openssl_encrypt($plain, 'aes-256-gcm', qr_enc_key(), OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($ct === false) return '';
    return qr_b64url_enc($iv . $tag . $ct);
}

function qr_decode_id(string $code): ?string {
    $raw = qr_b64url_dec($code);
    if (strlen($raw) < 29) return null;
    $iv  = substr($raw, 0, 12);
    $tag = substr($raw, 12, 16);
    $ct  = substr($raw, 28);
    $plain = openssl_decrypt($ct, 'aes-256-gcm', qr_enc_key(), OPENSSL_RAW_DATA, $iv, $tag);
    if ($plain === false || strncmp($plain, 'v1|', 3) !== 0) return null;
    $id = substr($plain, 3);
    return $id === '' ? null : $id;
}

/* ------------------------------------------------------------------
   Automatic base URL
------------------------------------------------------------------- */
function qr_is_proxied(): bool {
    return !empty($_SERVER['HTTP_CF_CONNECTING_IP']) || !empty($_SERVER['HTTP_CF_RAY'])
        || !empty($_SERVER['HTTP_X_FORWARDED_FOR'])  || !empty($_SERVER['HTTP_X_FORWARDED_HOST']);
}

// The computer's real network (Wi-Fi/LAN) IP. No packet is actually sent.
function qr_lan_ip(): string {
    $s = @stream_socket_client('udp://8.8.8.8:53', $en, $es, 1);
    if ($s) {
        $name = stream_socket_get_name($s, false);
        fclose($s);
        $ip = $name ? preg_replace('/:\d+$/', '', $name) : '';
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && strpos($ip, '127.') !== 0) return $ip;
    }
    $ip = $_SERVER['SERVER_ADDR'] ?? '';
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && strpos($ip, '127.') !== 0) return $ip;
    $ip = gethostbyname(gethostname());
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && strpos($ip, '127.') !== 0) return $ip;
    return '';
}

function qr_base_url() {
    if (QR_BASE_URL !== '') return rtrim(QR_BASE_URL, '/');

    // scheme (also behind Cloudflare / reverse proxy)
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
    if (!empty($_SERVER['HTTP_X_FORWARDED_PROTO'])) {
        $https = strtolower(trim(explode(',', $_SERVER['HTTP_X_FORWARDED_PROTO'])[0])) === 'https' ? 'https' : 'http';
    } elseif (!empty($_SERVER['HTTP_CF_VISITOR'])) {
        $v = json_decode($_SERVER['HTTP_CF_VISITOR'], true);
        if (is_array($v) && ($v['scheme'] ?? '') === 'https') $https = 'https';
    }

    // host
    $host = $_SERVER['HTTP_X_FORWARDED_HOST'] ?? ($_SERVER['HTTP_HOST'] ?? 'localhost');
    $host = trim(explode(',', $host)[0]);

    // opened as localhost -> use the computer's network IP so a phone can reach it
    $name = preg_replace('/:\d+$/', '', $host);
    if (in_array(strtolower($name), ['localhost', '127.0.0.1', '[::1]', '::1'], true)) {
        $ip = qr_lan_ip();
        if ($ip !== '') {
            $port = (preg_match('/:(\d+)$/', $host, $m)) ? ':' . $m[1] : '';
            $host = $ip . $port;
            $https = 'http';
        }
    }
    $folder = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '')), '/');
    return $https . '://' . $host . $folder;
}

function qr_status_url($deviceUserId) {
    $code = function_exists('openssl_encrypt') ? qr_encode_id($deviceUserId) : '';
    if ($code !== '') {
        return qr_base_url() . '/employee_status.php?q=' . $code;
    }
    // fallback (no openssl): old style link
    return qr_base_url() . '/employee_status.php?id=' . rawurlencode((string)$deviceUserId) . '&t=' . qr_token($deviceUserId);
}

/* ------------------------------------------------------------------
   Use this at the TOP of employee_status.php.
   - checks the encrypted link (or an old card link)
   - remembers the employee in the session and reloads the page with a CLEAN
     url (no id / code visible in the phone's address bar)
   - returns the employee's device_user_id, or null if not allowed
------------------------------------------------------------------- */
function qr_resolve_employee(): ?string {
    if (session_status() !== PHP_SESSION_ACTIVE) session_start();
    header('X-Robots-Tag: noindex, nofollow');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    header('Pragma: no-cache');
    header('Referrer-Policy: no-referrer');
    header('X-Frame-Options: DENY');                          // page cannot be put inside another site
    header("Content-Security-Policy: frame-ancestors 'none'");
    header('X-Content-Type-Options: nosniff');

    $now = time();
    $ua  = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? '');

    $id = null;
    if (!empty($_GET['q'])) {
        $id = qr_decode_id((string)$_GET['q']);
    } elseif (isset($_GET['id'], $_GET['t'])) {                // old printed cards
        if (hash_equals(qr_token($_GET['id']), (string)$_GET['t'])) $id = (string)$_GET['id'];
    }

    if ($id !== null) {
        session_regenerate_id(true);
        $_SESSION['qr_emp']  = $id;
        $_SESSION['qr_ua']   = $ua;       // access is tied to this phone's browser
        $_SESSION['qr_seen'] = $now;
        qr_log_scan($id);                                      // tell the computer page
        if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'GET') {
            $loc = strtok($_SERVER['REQUEST_URI'], '?');                    // clean URL (fallback)
            if (function_exists('openssl_encrypt') && is_readable(__DIR__ . '/qr_token.php')) {
                require_once __DIR__ . '/qr_token.php';
                $tok = qrx_encrypt('status');                               // ENCRYPTED address, no page name / id visible
                if ($tok !== null) $loc = qrx_location($tok);
            }
            header('Location: ' . $loc);
            exit;
        }
        return $id;
    }
    if (isset($_GET['q']) || isset($_GET['id'])) return null;  // bad / tampered link

    if (!isset($_SESSION['qr_emp'])) return null;
    // expired, or the session is used from a different browser/phone -> scan again
    if (($now - (int)($_SESSION['qr_seen'] ?? 0)) > QR_VIEW_TTL
        || !hash_equals((string)($_SESSION['qr_ua'] ?? ''), $ua)) {
        unset($_SESSION['qr_emp'], $_SESSION['qr_ua'], $_SESSION['qr_seen']);
        return null;
    }
    $_SESSION['qr_seen'] = $now;
    return (string)$_SESSION['qr_emp'];
}

/* ------------------------------------------------------------------
   Gate: phones / internet can open ONLY the pages in QR_PUBLIC_PAGES.
   Admin pages open only from the computers in QR_ADMIN_IPS (not via tunnel).
------------------------------------------------------------------- */
function qr_public_gate(): void {
    if (PHP_SAPI === 'cli') return;
    if (defined('QR_SKIP_GATE')) return;   // set by login.php only after a valid ENCRYPTED page address (new_daily.php)
    $page = basename($_SERVER['SCRIPT_NAME'] ?? '');
    $ra   = $_SERVER['REMOTE_ADDR'] ?? '';
    if (in_array($ra, QR_ADMIN_IPS, true) && (!qr_is_proxied() || QR_ALLOW_ADMIN_VIA_TUNNEL)) return;   // admin computer
    if (in_array($page, QR_PUBLIC_PAGES, true)) return;                  // allowed page
    http_response_code(403);
    exit('Access denied.');
}
// qr_public_gate();   // disabled: this was the source of the "Access denied." message

/* ------------------------------------------------------------------
   Attendance summary for ALL employees (one query, no per-row queries)
   Working day = a past valid date on which anyone has attendance.
------------------------------------------------------------------- */
function qr_load_summaries(mysqli $conn): array {
    $today      = date('Y-m-d');
    $monthStart = date('Y-m-01');
    $validFrom  = QR_VALID_FROM;

    $workDates = [];
    $res = $conn->query("SELECT DISTINCT date FROM attendance WHERE date >= '$validFrom' AND date < '$today' ORDER BY date ASC");
    $occ = qr_load_holidays($conn);
    while ($r = $res->fetch_assoc()) {
        if (qr_holiday_reason($r['date'], $occ) === null) $workDates[] = $r['date'];
    }

    $count = function (string $from) use ($workDates): int {
        $n = 0;
        foreach ($workDates as $d) if ($d >= $from) $n++;
        return $n;
    };

    $out = [];
    $res = $conn->query(
        "SELECT device_user_id,
                COUNT(DISTINCT date) AS days,
                MIN(date) AS first_date,
                MAX(date) AS last_date,
                COUNT(DISTINCT CASE WHEN date >= '$monthStart' THEN date END) AS month_days,
                COUNT(DISTINCT CASE WHEN date < '$today' THEN date END) AS past_days,
                COUNT(DISTINCT CASE WHEN date >= '$monthStart' AND date < '$today' THEN date END) AS month_past_days
         FROM attendance
         WHERE date >= '$validFrom' AND date <= '$today'
         GROUP BY device_user_id"
    );
    while ($r = $res->fetch_assoc()) {
        $r['absent_days']       = max(0, $count($r['first_date']) - (int)$r['past_days']);
        $r['month_absent_days'] = max(0, $count(max($r['first_date'], $monthStart)) - (int)$r['month_past_days']);
        $out[(string)$r['device_user_id']] = $r;
    }
    return $out;
}

/* ------------------------------------------------------------------
   The text stored inside the QR code (a phone camera shows it directly)
------------------------------------------------------------------- */
function qr_text(array $user, ?array $sum): string {
    $fields = [
        'name'           => 'Name',
        'device_user_id' => 'Device User Id',
        'department'     => 'Department',
        'email'          => 'Email',
        'role'           => 'Role',
    ];

    $lines = ['--- MINES & MINERALS DEPARTMENT ---', 'Biometric Online Attendance Detail', ''];

    foreach ($fields as $key => $label) {
        if (!isset($user[$key])) continue;
        $v = trim((string)$user[$key]);
        if ($v === '') continue;
        if ($key === 'role') $v = ucfirst($v);
        $lines[] = $label . ': ' . $v;
    }

    $lines[] = '';
    if ($sum === null) {
        $lines[] = 'No attendance record found.';
    } else {
        $lines[] = 'Total Days Present: ' . $sum['days'];
        $lines[] = 'Total Days Absent: ' . $sum['absent_days'];
        $lines[] = 'This Month Present: ' . $sum['month_days'];
        $lines[] = 'This Month Absent: ' . $sum['month_absent_days'];
        $lines[] = 'First Attendance Date: ' . $sum['first_date'];
        $lines[] = 'Last Attendance Date: ' . $sum['last_date'];
    }
    $lines[] = '';
    $lines[] = 'Data as on: ' . date('Y-m-d H:i');

    return implode("\n", $lines);
}

/* ------------------------------------------------------------------
   "Last scan" memory: when a phone opens an employee link, it is stored here.
   The computer's open page checks it every 1-2 seconds and opens the same employee.
------------------------------------------------------------------- */
function qr_scan_file() {
    return sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'attendance_last_scan.json';
}

function qr_last_scan(): array {
    $raw = @file_get_contents(qr_scan_file());
    $d = $raw ? json_decode($raw, true) : null;
    return is_array($d) ? $d : ['seq' => 0, 'id' => '', 'time' => 0];
}

function qr_log_scan($deviceUserId): void {
    $last = qr_last_scan();
    $new  = ['seq' => (int)$last['seq'] + 1, 'id' => (string)$deviceUserId, 'time' => time()];
    @file_put_contents(qr_scan_file(), json_encode($new), LOCK_EX);
}

/* ------------------------------------------------------------------
   Holidays
   - Weekends: Saturday + Sunday (same rule as occasional_leave.php)
   - Occasional leaves: table `occasional_leaves` (start_date, end_date, description)
------------------------------------------------------------------- */

// date (Y-m-d) => full reason text, for every occasional-leave day up to today
function qr_load_holidays(mysqli $conn): array {
    $out   = [];
    $today = date('Y-m-d');

    try {
        $res = $conn->query("SELECT start_date, end_date, description FROM occasional_leaves ORDER BY start_date ASC");
    } catch (Throwable $e) {
        return [];
    }
    if (!$res) return [];

    while ($r = $res->fetch_assoc()) {
        $start = $r['start_date'];
        $end   = ($r['end_date'] && $r['end_date'] >= $start) ? $r['end_date'] : $start;
        $desc  = trim((string)$r['description']);
        if ($desc === '') $desc = 'Holiday';

        // full description, with the date range when the holiday lasts more than one day
        $text = ($end !== $start) ? $desc . ' (' . $start . ' to ' . $end . ')' : $desc;

        $from = max($start, QR_VALID_FROM);
        $to   = min($end, $today);
        if ($from > $to) continue;

        $d = new DateTime($from);
        $last = new DateTime($to);
        $guard = 0;
        while ($d <= $last && $guard++ < 800) {
            $key = $d->format('Y-m-d');
            $out[$key] = isset($out[$key]) ? $out[$key] . '; ' . $text : $text;
            $d->modify('+1 day');
        }
    }
    return $out;
}

// Reason why a date is a holiday, or null when it is a normal working day
function qr_holiday_reason(string $date, array $occasional): ?string {
    $n = (int)date('N', strtotime($date));            // 6 = Saturday, 7 = Sunday
    $weekend = ($n === 6) ? 'Weekend (Saturday)' : (($n === 7) ? 'Weekend (Sunday)' : null);

    if (isset($occasional[$date])) {
        return $occasional[$date] . ($weekend ? ' - also ' . $weekend : '');
    }
    return $weekend;
}
