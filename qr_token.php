<?php
// Shared helpers for ENCRYPTED page addresses / QR codes.
// Used by login.php, leaves_record.php and new_daily.php - keep this file in the same folder as them.
// (All function names start with qrx_ so they never clash with the qr_* functions of qr_config.php.)
//
// QR_URL_MODE decides how the encrypted address looks:
//   'path'  -> https://site/folder/<token>                 the real page name is NOT visible
//              (needs the .htaccess rewrite rule)
//   'index' -> https://site/folder/index2.php?q=<token>    needs no server setting
//   'query' -> https://site/folder/login.php?q=<token>     always works
if (!defined('QR_URL_MODE')) {
    define('QR_URL_MODE', 'path');
}
if (!defined('QR_ENTRY_FILE')) {
    define('QR_ENTRY_FILE', 'index2.php');      // file that just loads login.php (used in 'index' mode)
}

// ---------- Site address for the QR code (no access gate) ----------
// Whoever scans the QR code, on any mobile, can open the page.
// Optional: to force an address, add  define('QR_PUBLIC_BASE_URL', 'http://192.168.1.20/mines_attendance_system-main');
// (QR_BASE_URL from qr_config.php is used too, when it is filled.)
if (!function_exists('qrx_lan_ip')) {
    // IP of this computer on the Wi-Fi / LAN (what a phone must use instead of "localhost")
    function qrx_lan_ip() {
        $ok = function ($v) {
            return filter_var($v, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false
                && strpos($v, '127.') !== 0 && strpos($v, '169.254.') !== 0;
        };
        $ip = '';
        $s = @stream_socket_client('udp://8.8.8.8:53', $errno, $errstr, 1);   // nothing is sent; only picks the LAN adapter
        if ($s) {
            $name = (string)stream_socket_get_name($s, false);
            fclose($s);
            $ip = preg_replace('/:\d+$/', '', $name);
        }
        if (!$ok($ip)) {
            $ip = isset($_SERVER['SERVER_ADDR']) ? (string)$_SERVER['SERVER_ADDR'] : '';
        }
        if (!$ok($ip)) {
            $ip = gethostbyname(gethostname());
        }
        return $ok($ip) ? $ip : '';
    }

    function qrx_base_url() {
        if (defined('QR_PUBLIC_BASE_URL') && QR_PUBLIC_BASE_URL !== '') {
            return rtrim(QR_PUBLIC_BASE_URL, '/');
        }
        if (defined('QR_BASE_URL') && QR_BASE_URL !== '') {
            return rtrim(QR_BASE_URL, '/');
        }
        $scheme = ((!empty($_SERVER['HTTPS']) && strtolower($_SERVER['HTTPS']) !== 'off')
                || (isset($_SERVER['SERVER_PORT']) && (int)$_SERVER['SERVER_PORT'] === 443)) ? 'https' : 'http';
        if (!empty($_SERVER['HTTP_X_FORWARDED_PROTO'])) {                 // behind a Cloudflare tunnel / proxy
            $first  = explode(',', $_SERVER['HTTP_X_FORWARDED_PROTO']);
            $scheme = (strtolower(trim($first[0])) === 'https') ? 'https' : 'http';
        } elseif (!empty($_SERVER['HTTP_CF_VISITOR'])) {
            $v = json_decode($_SERVER['HTTP_CF_VISITOR'], true);
            if (is_array($v) && isset($v['scheme']) && $v['scheme'] === 'https') {
                $scheme = 'https';
            }
        }
        if (!empty($_SERVER['HTTP_X_FORWARDED_HOST'])) {
            $hostHeader = $_SERVER['HTTP_X_FORWARDED_HOST'];
        } elseif (!empty($_SERVER['HTTP_HOST'])) {
            $hostHeader = $_SERVER['HTTP_HOST'];
        } else {
            $hostHeader = 'localhost';
        }
        $parts = explode(',', $hostHeader);
        $hostHeader = trim($parts[0]);
        $host = $hostHeader;
        $port = '';
        if (preg_match('/^(\[[^\]]+\]|[^:]+)(?::(\d+))?$/', $hostHeader, $m)) {
            $host = $m[1];
            $port = isset($m[2]) ? $m[2] : '';
        }
        if (in_array(strtolower($host), array('localhost', '127.0.0.1', '[::1]'), true)) {
            $lan = qrx_lan_ip();                     // a phone cannot reach "localhost" -> use the PC's Wi-Fi IP
            if ($lan !== '') {
                $host   = $lan;
                $scheme = 'http';
            }
        }
        $dir = str_replace('\\', '/', dirname(isset($_SERVER['SCRIPT_NAME']) ? $_SERVER['SCRIPT_NAME'] : '/'));
        $dir = ($dir === '/' || $dir === '.') ? '' : rtrim($dir, '/');
        return $scheme . '://' . $host . ($port !== '' ? ':' . $port : '') . $dir;
    }
}

// ---------- Encrypted QR link (AES-256-GCM) ----------
// The secret key lives in qr_secret.php (auto-created, returns nothing if opened in a browser).
// You can also define('QRX_SECRET_KEY', 'your long random text'); before this file is loaded.
if (!function_exists('qrx_key')) {
    function qrx_key() {
        if (defined('QRX_SECRET_KEY') && QRX_SECRET_KEY !== '') {
            return hash('sha256', QRX_SECRET_KEY, true);
        }
        $file = __DIR__ . '/qr_secret.php';
        if (is_readable($file)) {
            $k = include $file;
            if (is_string($k) && strlen($k) >= 32) {
                return hash('sha256', $k, true);
            }
        }
        $k = bin2hex(random_bytes(32));
        $code = "<?php\nreturn '" . $k . "';\n";
        if (@file_put_contents($file, $code, LOCK_EX) !== false) {
            @chmod($file, 0600);
        }
        return hash('sha256', $k, true);
    }
    function qrx_encrypt($plain) {
        $iv  = random_bytes(12);
        $tag = '';
        $ct  = openssl_encrypt($plain, 'aes-256-gcm', qrx_key(), OPENSSL_RAW_DATA, $iv, $tag, '', 16);
        if ($ct === false) {
            return null;
        }
        return rtrim(strtr(base64_encode($iv . $tag . $ct), '+/', '-_'), '=');
    }
    function qrx_decrypt($token) {
        $raw = base64_decode(strtr($token, '-_', '+/'), true);
        if ($raw === false || strlen($raw) < 29) {
            return null;
        }
        $pt = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', qrx_key(), OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16));
        return $pt === false ? null : $pt;
    }
}

// Full address for a token, as it must be written inside a QR code.
if (!function_exists('qrx_page_url')) {
    function qrx_page_url($token) {
        if (QR_URL_MODE === 'index') { return qrx_base_url() . '/' . QR_ENTRY_FILE . '?q=' . $token; }
        if (QR_URL_MODE === 'path')  { return qrx_base_url() . '/' . $token; }
        return qrx_base_url() . '/login.php?q=' . $token;
    }
    // The Location value for a token (relative to the current folder).
    function qrx_location($token) {
        if (QR_URL_MODE === 'index') { return QR_ENTRY_FILE . '?q=' . $token; }
        if (QR_URL_MODE === 'path')  { return $token; }
        return 'login.php?q=' . $token;
    }
    // Send the browser to the encrypted address (call exit afterwards).
    function qrx_redirect_to($token) {
        header('Location: ' . qrx_location($token));
    }
}
