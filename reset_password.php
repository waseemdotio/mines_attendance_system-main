<?php
// reset_password.php
// 1) The user types the Device User ID  ->  Name, Email, Role, Department and Status are filled in automatically.
// 2) Name, Department, Role and Status are read-only. The user can change the EMAIL and the PASSWORD.
// 3) EMAIL OTP: a 6-digit code is e-mailed to the REGISTERED e-mail of that user. Only after the correct code is
//    entered can the user set the new password (and change the e-mail).
// Table used: users  (id, device_user_id, name, email, password, role, department, status ...)

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax']);
    session_start();
}
include_once 'db.php';          // gives $conn (mysqli)

const MIN_PASSWORD_LENGTH = 8;  // change here if you want shorter / longer passwords
const MAX_PASSWORD_LENGTH = 72; // bcrypt only uses the first 72 characters

// ---- Email OTP settings ----
const OTP_LENGTH       = 6;     // digits in the code
const OTP_TTL          = 600;   // code is valid for 10 minutes
const OTP_MAX_TRIES    = 5;     // wrong attempts allowed per code
const OTP_RESEND_WAIT  = 60;    // seconds before a new code can be requested
const OTP_MAX_SENDS    = 5;     // max codes per hour (per browser session)
const OTP_VERIFIED_TTL = 900;   // after a correct code the user has 15 minutes to set the password
const MAIL_FROM_NAME   = 'Mines & Minerals Department';

// ---- SMTP (how the email is sent) ----
// XAMPP / localhost cannot use PHP mail(), so fill in an SMTP account. Gmail example:
//   1) Google Account -> Security -> turn ON 2-Step Verification
//   2) Google Account -> Security -> App passwords -> create one (16 letters) and paste it in SMTP_PASS (no spaces)
// Leave SMTP_HOST empty ('') to use PHP mail() instead (works only on a configured hosting server).
// IMPORTANT: do not upload this password to GitHub - keep it in a private config file if the repo is public.
const SMTP_HOST        = 'smtp.gmail.com';
const SMTP_PORT        = 587;                    // 587 with 'tls'  |  465 with 'ssl'
const SMTP_SECURE      = 'tls';                  // 'tls' (STARTTLS), 'ssl', or '' for none
const SMTP_USER        = 'wn954612@gmail.com';  // <-- CHANGE
const SMTP_PASS        = 'kfbslhzjqmgadykh';     // <-- CHANGE (Gmail App Password)
const MAIL_FROM        = 'wn954612@gmail.com';  // <-- CHANGE: for Gmail this must be the same as SMTP_USER
const SMTP_VERIFY_PEER = true;                   // if you get a "TLS handshake failed" error on XAMPP, set false for local testing only
const SMTP_DEBUG       = true;                   // true = show the real error on the page (set false when live)

header('Cache-Control: no-store');

if (empty($_SESSION['rp_csrf'])) {
    $_SESSION['rp_csrf'] = bin2hex(random_bytes(32));
}
$csrf = $_SESSION['rp_csrf'];

function rp_h($v) { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }

// one user by Device User ID (prepared statement - no SQL injection)
function rp_find_user($conn, $deviceId) {
    $stmt = $conn->prepare("SELECT id, device_user_id, name, email, role, department, status, profile_picture
                            FROM users WHERE device_user_id = ? LIMIT 1");
    $stmt->bind_param('i', $deviceId);
    $stmt->execute();
    $row = $stmt->get_result()->fetch_assoc();
    $stmt->close();
    return $row ?: null;
}

// public URL of a user's picture ('' when there is none / the file is missing)
function rp_pic_url($path) {
    $path = (string)$path;
    if ($path === '' || strpos($path, 'uploads/') !== 0 || strpos($path, '..') !== false) { return ''; }
    $abs = __DIR__ . '/' . $path;
    return is_file($abs) ? $path . '?v=' . filemtime($abs) : '';
}

// validates + stores an uploaded picture; returns [relative path or null, error text]
function rp_save_picture($key, $prefix) {
    if (!isset($_FILES[$key]) || $_FILES[$key]['error'] === UPLOAD_ERR_NO_FILE) { return [null, '']; }   // no new picture chosen
    $f = $_FILES[$key];
    if ($f['error'] !== UPLOAD_ERR_OK) { return [null, 'Picture upload failed. Please try again.']; }
    if ($f['size'] > 2 * 1024 * 1024)  { return [null, 'Picture is too big (maximum 2 MB).']; }
    $mime = (new finfo(FILEINFO_MIME_TYPE))->file($f['tmp_name']);
    $allowed = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp', 'image/gif' => 'gif'];
    if (!isset($allowed[$mime]) || @getimagesize($f['tmp_name']) === false) {
        return [null, 'Only JPG, PNG, WEBP or GIF pictures are allowed.'];
    }
    $rel = 'uploads/profile_pictures/';
    $abs = __DIR__ . '/' . $rel;
    if (!is_dir($abs) && !mkdir($abs, 0755, true)) { return [null, 'Could not create the uploads folder.']; }
    $file = $prefix . '_' . bin2hex(random_bytes(8)) . '.' . $allowed[$mime];
    if (!move_uploaded_file($f['tmp_name'], $abs . $file)) { return [null, 'Could not save the picture.']; }
    return [$rel . $file, ''];
}

// stores a camera photo sent as a data URL (hidden field); returns [relative path or null, error text]
function rp_save_camera_picture($data, $prefix) {
    $head = 'data:image/jpeg;base64,';
    if ($data === '') { return [null, '']; }
    if (strpos($data, $head) !== 0) { return [null, 'Camera picture is not valid. Please take it again.']; }
    $bin = base64_decode(substr($data, strlen($head)), true);
    if ($bin === false) { return [null, 'Camera picture is not valid. Please take it again.']; }
    if (strlen($bin) > 2 * 1024 * 1024) { return [null, 'Picture is too big (maximum 2 MB).']; }
    $info = @getimagesizefromstring($bin);
    if ($info === false || $info['mime'] !== 'image/jpeg') { return [null, 'Camera picture is not valid. Please take it again.']; }
    $rel = 'uploads/profile_pictures/';
    $abs = __DIR__ . '/' . $rel;
    if (!is_dir($abs) && !mkdir($abs, 0755, true)) { return [null, 'Could not create the uploads folder.']; }
    $file = $prefix . '_' . bin2hex(random_bytes(8)) . '.jpg';
    if (file_put_contents($abs . $file, $bin) === false) { return [null, 'Could not save the picture.']; }
    return [$rel . $file, ''];
}

/* ------------------------------------------------------------------
   Phone camera by QR code (page open on the computer, photo taken on the phone)
------------------------------------------------------------------- */
function rp_cam_file($token, $ext) { return sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rp_cam_' . $token . '.' . $ext; }
function rp_cam_token($t) { return preg_match('/^[a-f0-9]{32}$/', (string)$t) ? (string)$t : ''; }
// true while the computer is waiting for this photo (10 minutes)
function rp_cam_waiting($token) {
    $f = $token === '' ? '' : rp_cam_file($token, 'pending');
    return $f !== '' && is_file($f) && time() - filemtime($f) <= 600;
}
// the phone cannot open "localhost", so the link needs this computer's Wi-Fi address
function rp_lan_ip() {
    $s = @stream_socket_client('udp://8.8.8.8:53', $en, $es, 2);   // sends nothing, only finds the local address
    if ($s) {
        $ip = preg_replace('/:\d+$/', '', (string)stream_socket_get_name($s, false));
        fclose($s);
        if ($ip !== '' && $ip !== '0.0.0.0') { return $ip; }
    }
    return gethostbyname((string)gethostname());
}

$camAct = $_SERVER['REQUEST_METHOD'] === 'POST' ? (string)($_POST['action'] ?? '') : '';

// computer: make a new one-time link / ask if the photo has arrived
if ($camAct === 'cam_start' || $camAct === 'cam_poll') {
    header('Content-Type: application/json; charset=utf-8');
    if (!hash_equals($csrf, (string)($_POST['csrf'] ?? ''))) {
        http_response_code(403);
        echo json_encode(['ok' => false, 'msg' => 'Session expired. Please reload the page.']);
        exit;
    }
    $t = rp_cam_token($_SESSION['rp_cam'] ?? '');
    if ($camAct === 'cam_start') {
        if ($t !== '') { @unlink(rp_cam_file($t, 'pending')); @unlink(rp_cam_file($t, 'jpg')); }
        $t = bin2hex(random_bytes(16));
        $_SESSION['rp_cam'] = $t;
        touch(rp_cam_file($t, 'pending'));
        $host = (string)($_SERVER['HTTP_HOST'] ?? 'localhost');
        if (preg_match('/^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/i', $host, $m)) { $host = rp_lan_ip() . ($m[2] ?? ''); }
        $https = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
        echo json_encode(['ok' => true, 'url' => ($https ? 'https' : 'http') . '://' . $host . $_SERVER['SCRIPT_NAME'] . '?cam=' . $t]);
        exit;
    }
    $f = $t === '' ? '' : rp_cam_file($t, 'jpg');
    if ($f !== '' && is_file($f)) {
        $data = 'data:image/jpeg;base64,' . base64_encode((string)file_get_contents($f));
        @unlink($f);
        echo json_encode(['ok' => true, 'picture' => $data]);
        exit;
    }
    echo json_encode(['ok' => true, 'picture' => '']);
    exit;
}

// phone: receive the photo
if ($camAct === 'cam_upload') {
    header('Content-Type: application/json; charset=utf-8');
    $t = rp_cam_token($_POST['token'] ?? '');
    if (!rp_cam_waiting($t)) {
        echo json_encode(['ok' => false, 'msg' => 'Link purana ho gaya. Computer par naya QR code banayein.']);
        exit;
    }
    $data = (string)($_POST['picture'] ?? '');
    $head = 'data:image/jpeg;base64,';
    $bin = strpos($data, $head) === 0 ? base64_decode(substr($data, strlen($head)), true) : false;
    $info = ($bin !== false && strlen($bin) <= 2 * 1024 * 1024) ? @getimagesizefromstring($bin) : false;
    if (!$info || $info['mime'] !== 'image/jpeg' || file_put_contents(rp_cam_file($t, 'jpg'), $bin) === false) {
        echo json_encode(['ok' => false, 'msg' => 'Photo save nahi ho saki. Dobara try karein.']);
        exit;
    }
    @unlink(rp_cam_file($t, 'pending'));
    echo json_encode(['ok' => true]);
    exit;
}

// phone: the small camera page opened by the QR code
if (isset($_GET['cam'])) {
    $t = rp_cam_token($_GET['cam']);
    $open = rp_cam_waiting($t);
    ?><!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Mobile Camera</title>
<style>body{margin:0;padding:24px 16px;font-family:Segoe UI,Arial,sans-serif;background:#06140e;color:#eef3ef;text-align:center}
label{display:block;margin:18px 0;padding:18px;border-radius:14px;background:#e8c547;color:#10261b;font-weight:800;font-size:1.15rem}
input{position:absolute;left:-9999px}img{max-width:100%;border-radius:14px;margin-top:10px}</style></head><body>
<h2>Profile Picture</h2>
<?php if (!$open): ?>
<p>Link purana ho gaya. Computer par naya QR code banayein.</p>
<?php else: ?>
<label id="btn" for="f">Camera kholein</label>
<input type="file" id="f" accept="image/*" capture="user">
<p id="m">Photo lete hi wo computer par chali jayegi.</p>
<img id="p" alt="" hidden>
<script>
var f = document.getElementById('f'), m = document.getElementById('m');
f.addEventListener('change', function () {
    var file = f.files && f.files[0];
    if (!file) { return; }
    var url = URL.createObjectURL(file), img = new Image();
    img.onload = function () {
        var k = Math.min(1, 1280 / Math.max(img.naturalWidth, img.naturalHeight));
        var c = document.createElement('canvas');
        c.width = Math.round(img.naturalWidth * k); c.height = Math.round(img.naturalHeight * k);
        c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
        URL.revokeObjectURL(url);
        var data = c.toDataURL('image/jpeg', 0.85), body = new FormData();
        document.getElementById('p').src = data; document.getElementById('p').hidden = false;
        body.append('action', 'cam_upload');
        body.append('token', '<?php echo $t; ?>');
        body.append('picture', data);
        m.textContent = 'Bhej rahe hain...';
        fetch(location.pathname, { method: 'POST', body: body })
            .then(function (r) { return r.json(); })
            .then(function (d) {
                m.textContent = d.ok ? 'Photo computer par bhej di. Ab computer dekhein.' : d.msg;
                if (d.ok) { document.getElementById('btn').hidden = true; }
            })
            .catch(function () { m.textContent = 'Photo nahi gayi. Wi-Fi check karke dobara photo lein.'; });
        f.value = '';
    };
    img.onerror = function () { m.textContent = 'Ye photo open nahi hui. Dobara lein.'; };
    img.src = url;
});
</script>
<?php endif; ?>
</body></html>
<?php
    exit;
}

/* ------------------------------------------------------------------
   AJAX: step 1 - the user types the email. If it belongs to an account the answer says
   whether it is an admin or an employee. Only an admin may continue (the Device User ID
   of an admin is returned so the next steps can run exactly as before).
------------------------------------------------------------------- */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'lookup_email') {
    header('Content-Type: application/json; charset=utf-8');

    if (!hash_equals($csrf, (string)($_POST['csrf'] ?? ''))) {
        http_response_code(403);
        echo json_encode(['ok' => false, 'msg' => 'Session expired. Please reload the page.']);
        exit;
    }
    $mail = trim((string)($_POST['email'] ?? ''));
    if ($mail === '' || strlen($mail) > 255 || !filter_var($mail, FILTER_VALIDATE_EMAIL)) {
        echo json_encode(['ok' => false, 'msg' => 'Please enter a valid email address.']);
        exit;
    }
    try {
        $stmt = $conn->prepare("SELECT device_user_id, role FROM users WHERE email = ? LIMIT 1");
        $stmt->bind_param('s', $mail);
        $stmt->execute();
        $row = $stmt->get_result()->fetch_assoc();
        $stmt->close();
    } catch (Throwable $e) {
        echo json_encode(['ok' => false, 'msg' => 'Database error. Please try again.']);
        exit;
    }
    if (!$row) {
        echo json_encode(['ok' => false, 'msg' => 'No account was found with this email.']);
        exit;
    }
    $isAdmin = (strtolower((string)$row['role']) === 'admin');
    echo json_encode([
        'ok'             => true,
        'role'           => $isAdmin ? 'admin' : 'employee',
        'allowed'        => $isAdmin,
        // the Device User ID is given out only for an admin (it is needed for the next steps)
        'device_user_id' => ($isAdmin && $row['device_user_id'] !== null) ? (string)$row['device_user_id'] : '',
    ]);
    exit;
}

/* ------------------------------------------------------------------
   AJAX: find the user while the Device User ID is typed (autofill)
------------------------------------------------------------------- */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'lookup') {
    header('Content-Type: application/json; charset=utf-8');

    if (!hash_equals($csrf, (string)($_POST['csrf'] ?? ''))) {
        http_response_code(403);
        echo json_encode(['ok' => false, 'msg' => 'Session expired. Please reload the page.']);
        exit;
    }
    $dev = trim((string)($_POST['device_user_id'] ?? ''));
    if (!preg_match('/^\d{1,10}$/', $dev)) {
        echo json_encode(['ok' => false, 'msg' => 'Device User ID must be a number.']);
        exit;
    }
    try {
        $u = rp_find_user($conn, (int)$dev);
    } catch (Throwable $e) {
        echo json_encode(['ok' => false, 'msg' => 'Database error. Please try again.']);
        exit;
    }
    if (!$u) {
        echo json_encode(['ok' => false, 'msg' => 'No user found with this Device User ID.']);
        exit;
    }
    if (strtolower((string)$u['role']) !== 'admin') {
        echo json_encode(['ok' => false, 'msg' => 'Password reset is available for admin accounts only.']);
        exit;
    }
    echo json_encode(['ok' => true, 'user' => [
        'name'       => (string)$u['name'],
        'email'      => (string)($u['email'] ?? ''),
        'role'       => (string)$u['role'],
        'department' => (string)($u['department'] ?? ''),
        'status'     => (string)$u['status'],
        'picture'    => rp_pic_url($u['profile_picture'] ?? ''),
    ], 'verified' => rp_otp_ok($u)]);
    exit;
}

/* ------------------------------------------------------------------
   Email OTP helpers
------------------------------------------------------------------- */
function rp_json($arr, $code = 200) {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($arr);
    exit;
}

// ab***@gmail.com
function rp_mask_email($e) {
    $p = explode('@', (string)$e, 2);
    if (count($p) !== 2) { return '***'; }
    $l = $p[0];
    return substr($l, 0, min(2, strlen($l))) . str_repeat('*', max(1, strlen($l) - 2)) . '@' . $p[1];
}

// ---- minimal SMTP client (no library needed) ----
function rp_smtp_reply($fp) {
    $data = '';
    while (($line = fgets($fp, 515)) !== false) {
        $data .= $line;
        if (strlen($line) < 4 || $line[3] === ' ') { break; }
    }
    return $data;
}
function rp_smtp_cmd($fp, $cmd, array $okCodes, &$err, $label) {
    if ($cmd !== null) { fwrite($fp, $cmd . "\r\n"); }
    $r = rp_smtp_reply($fp);
    if ($r === '' || !in_array(substr($r, 0, 3), $okCodes, true)) {
        $err = $label . ': ' . ($r === '' ? 'no reply (timeout)' : trim($r));
        return false;
    }
    return true;
}
function rp_smtp_send($to, $subject, $html, &$err) {
    $err = '';
    $v   = SMTP_VERIFY_PEER;
    $ctx = stream_context_create(['ssl' => ['verify_peer' => $v, 'verify_peer_name' => $v, 'allow_self_signed' => !$v]]);
    $fp  = @stream_socket_client((SMTP_SECURE === 'ssl' ? 'ssl://' : 'tcp://') . SMTP_HOST . ':' . SMTP_PORT,
                                 $en, $es, 15, STREAM_CLIENT_CONNECT, $ctx);
    if (!$fp) { $err = 'Cannot connect to ' . SMTP_HOST . ':' . SMTP_PORT . ' - ' . $es . ' (' . $en . ')'; return false; }
    stream_set_timeout($fp, 15);
    $ok = false;
    do {
        if (!rp_smtp_cmd($fp, null, ['220'], $err, 'greeting')) { break; }
        if (!rp_smtp_cmd($fp, 'EHLO localhost', ['250'], $err, 'EHLO')) { break; }
        if (SMTP_SECURE === 'tls') {
            if (!rp_smtp_cmd($fp, 'STARTTLS', ['220'], $err, 'STARTTLS')) { break; }
            if (!@stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) {
                $err = 'TLS handshake failed (enable extension=openssl in php.ini, or set SMTP_VERIFY_PEER to false for local testing)';
                break;
            }
            if (!rp_smtp_cmd($fp, 'EHLO localhost', ['250'], $err, 'EHLO')) { break; }
        }
        if (SMTP_USER !== '') {
            if (!rp_smtp_cmd($fp, 'AUTH LOGIN', ['334'], $err, 'AUTH')) { break; }
            if (!rp_smtp_cmd($fp, base64_encode(SMTP_USER), ['334'], $err, 'username')) { break; }
            if (!rp_smtp_cmd($fp, base64_encode(SMTP_PASS), ['235'], $err, 'login failed')) { break; }
        }
        if (!rp_smtp_cmd($fp, 'MAIL FROM:<' . MAIL_FROM . '>', ['250'], $err, 'MAIL FROM')) { break; }
        if (!rp_smtp_cmd($fp, 'RCPT TO:<' . $to . '>', ['250', '251'], $err, 'RCPT TO')) { break; }
        if (!rp_smtp_cmd($fp, 'DATA', ['354'], $err, 'DATA')) { break; }
        $msg = 'Date: ' . date('r') . "\r\n"
             . 'From: =?UTF-8?B?' . base64_encode(MAIL_FROM_NAME) . '?= <' . MAIL_FROM . ">\r\n"
             . 'To: <' . $to . ">\r\n"
             . 'Subject: =?UTF-8?B?' . base64_encode($subject) . "?=\r\n"
             . 'Message-ID: <' . bin2hex(random_bytes(8)) . '@' . SMTP_HOST . ">\r\n"
             . "MIME-Version: 1.0\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"
             . chunk_split(base64_encode($html));
        fwrite($fp, $msg . "\r\n.\r\n");
        if (!rp_smtp_cmd($fp, null, ['250'], $err, 'message rejected')) { break; }
        $ok = true;
    } while (false);
    if ($ok) { @fwrite($fp, "QUIT\r\n"); }
    @fclose($fp);
    return $ok;
}

// Sends the code (SMTP if SMTP_HOST is set, otherwise PHP mail()). $err gets the reason when it fails.
function rp_send_otp_mail($to, $name, $code, &$err = '') {
    $mins    = (int)(OTP_TTL / 60);
    $subject = 'Your verification code: ' . $code;
    $body = '<div style="font-family:Segoe UI,Arial,sans-serif;font-size:15px;color:#222">'
          . '<p>Hello ' . rp_h($name) . ',</p>'
          . '<p>Your password reset verification code is:</p>'
          . '<p style="font-size:28px;font-weight:bold;letter-spacing:6px;margin:12px 0">' . rp_h($code) . '</p>'
          . '<p>This code is valid for ' . $mins . ' minutes. If you did not ask for it, ignore this email and do not share the code with anyone.</p>'
          . '<p style="color:#777;font-size:12px">Online Attendance Monitoring System</p></div>';
    if (SMTP_HOST !== '') {
        return rp_smtp_send($to, $subject, $body, $err);
    }
    $headers  = "MIME-Version: 1.0\r\n";
    $headers .= "Content-Type: text/html; charset=UTF-8\r\n";
    $headers .= 'From: ' . MAIL_FROM_NAME . ' <' . MAIL_FROM . ">\r\n";
    $sent = @mail($to, $subject, $body, $headers);
    if (!$sent) { $err = 'PHP mail() failed - set SMTP_HOST and SMTP_USER/SMTP_PASS at the top of this file.'; }
    return $sent;
}

// true when this user passed the OTP check in this session and the time window is still open
function rp_otp_ok($u) {
    $o = $_SESSION['rp_otp'] ?? null;
    return $o && !empty($o['verified']) && (int)$o['uid'] === (int)$u['id'] && time() <= (int)($o['verified_until'] ?? 0);
}

/* ------------------------------------------------------------------
   AJAX: send the code / check the code
------------------------------------------------------------------- */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && in_array(($_POST['action'] ?? ''), ['send_otp', 'verify_otp'], true)) {
    $act = $_POST['action'];

    if (!hash_equals($csrf, (string)($_POST['csrf'] ?? ''))) {
        rp_json(['ok' => false, 'msg' => 'Session expired. Please reload the page.'], 403);
    }
    $dev = trim((string)($_POST['device_user_id'] ?? ''));
    if (!preg_match('/^\d{1,10}$/', $dev)) {
        rp_json(['ok' => false, 'msg' => 'Device User ID must be a number.']);
    }
    try {
        $u = rp_find_user($conn, (int)$dev);
    } catch (Throwable $e) {
        rp_json(['ok' => false, 'msg' => 'Database error. Please try again.']);
    }
    if (!$u) {
        rp_json(['ok' => false, 'msg' => 'No user found with this Device User ID.']);
    }
    if (strtolower((string)$u['role']) !== 'admin') {
        rp_json(['ok' => false, 'msg' => 'Password reset is available for admin accounts only.']);
    }
    $uid = (int)$u['id'];
    $otp = $_SESSION['rp_otp'] ?? null;
    if ($otp && (int)$otp['uid'] !== $uid) { $otp = null; }      // code belongs to another user

    /* ---- send a new code ---- */
    if ($act === 'send_otp') {
        // the code always goes to the email saved in the database, NOT to an email typed on this page
        $mail = trim((string)($u['email'] ?? ''));
        if ($mail === '' || !filter_var($mail, FILTER_VALIDATE_EMAIL)) {
            rp_json(['ok' => false, 'msg' => 'No valid email is saved for this user. Please contact the administrator.']);
        }
        $first = time(); $sends = 0;
        if ($otp) {
            $wait = OTP_RESEND_WAIT - (time() - (int)$otp['sent_at']);
            if ($wait > 0) {
                rp_json(['ok' => false, 'wait' => $wait, 'msg' => 'Please wait ' . $wait . ' seconds before asking for a new code.']);
            }
            $first = (int)$otp['first']; $sends = (int)$otp['sends'];
            if (time() - $first >= 3600) { $first = time(); $sends = 0; }
            if ($sends >= OTP_MAX_SENDS) {
                rp_json(['ok' => false, 'msg' => 'Too many codes requested. Please try again after some time.']);
            }
        }
        $code = str_pad((string)random_int(0, (10 ** OTP_LENGTH) - 1), OTP_LENGTH, '0', STR_PAD_LEFT);
        $_SESSION['rp_otp'] = [
            'uid' => $uid, 'dev' => $dev, 'hash' => password_hash($code, PASSWORD_DEFAULT),
            'exp' => time() + OTP_TTL, 'tries' => 0, 'sent_at' => time(),
            'first' => $first, 'sends' => $sends + 1, 'verified' => false,
        ];
        $why = '';
        if (!rp_send_otp_mail($mail, (string)$u['name'], $code, $why)) {
            unset($_SESSION['rp_otp']);
            error_log('reset_password.php: could not send OTP mail for user id ' . $uid . ' - ' . $why);
            rp_json(['ok' => false, 'msg' => 'Could not send the email. Please try again or contact the administrator.'
                                           . (SMTP_DEBUG ? ' [' . $why . ']' : '')]);
        }
        rp_json(['ok' => true, 'wait' => OTP_RESEND_WAIT, 'mins' => (int)(OTP_TTL / 60),
                 'msg' => 'A ' . OTP_LENGTH . '-digit code was sent to ' . rp_mask_email($mail) . '.']);
    }

    /* ---- check the code ---- */
    $code = trim((string)($_POST['code'] ?? ''));
    if (!$otp) {
        rp_json(['ok' => false, 'msg' => 'Please request a verification code first.']);
    }
    if (!empty($otp['verified'])) {
        rp_json(['ok' => true, 'msg' => 'Email already verified.']);
    }
    if (time() > (int)$otp['exp']) {
        unset($_SESSION['rp_otp']);
        rp_json(['ok' => false, 'expired' => true, 'msg' => 'This code has expired. Please request a new one.']);
    }
    if (!preg_match('/^\d{' . OTP_LENGTH . '}$/', $code)) {
        rp_json(['ok' => false, 'msg' => 'Enter the ' . OTP_LENGTH . '-digit code.']);
    }
    $otp['tries']++;
    if (password_verify($code, $otp['hash'])) {
        $otp['verified'] = true;
        $otp['hash'] = '';
        $otp['verified_until'] = time() + OTP_VERIFIED_TTL;
        $_SESSION['rp_otp'] = $otp;
        rp_json(['ok' => true, 'msg' => 'Email verified.']);
    }
    if ($otp['tries'] >= OTP_MAX_TRIES) {
        unset($_SESSION['rp_otp']);
        rp_json(['ok' => false, 'expired' => true, 'msg' => 'Too many wrong attempts. Please request a new code.']);
    }
    $_SESSION['rp_otp'] = $otp;
    rp_json(['ok' => false, 'msg' => 'Wrong code. ' . (OTP_MAX_TRIES - $otp['tries']) . ' attempt(s) left.']);
}

/* ------------------------------------------------------------------
   Change the password
------------------------------------------------------------------- */
$done     = false;
$error    = '';
$devValue = '';
$emailValue = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'reset') {
    $devValue = trim((string)($_POST['device_user_id'] ?? ''));
    $pw       = (string)($_POST['password'] ?? '');
    $pw2      = (string)($_POST['confirm'] ?? '');
    $emailValue = trim((string)($_POST['email'] ?? ''));

    if (!hash_equals($csrf, (string)($_POST['csrf'] ?? ''))) {
        $error = 'Session expired. Please try again.';
    } elseif (!preg_match('/^\d{1,10}$/', $devValue)) {
        $error = 'Please enter a valid Device User ID.';
    } elseif ($emailValue === '' || strlen($emailValue) > 255 || !filter_var($emailValue, FILTER_VALIDATE_EMAIL)) {
        $error = 'Please enter a valid email address.';
    } elseif (strlen($pw) < MIN_PASSWORD_LENGTH) {
        $error = 'Password must be at least ' . MIN_PASSWORD_LENGTH . ' characters.';
    } elseif (strlen($pw) > MAX_PASSWORD_LENGTH) {
        $error = 'Password must be at most ' . MAX_PASSWORD_LENGTH . ' characters.';
    } elseif ($pw !== $pw2) {
        $error = 'The two passwords do not match.';
    } else {
        try {
            $u = rp_find_user($conn, (int)$devValue);
            if (!$u) {
                $error = 'No user found with this Device User ID.';
            } elseif (strtolower((string)$u['role']) !== 'admin') {
                $error = 'Password reset is available for admin accounts only.';
            } elseif (!rp_otp_ok($u)) {
                $error = 'Please verify your email with the code first (the code may have expired).';
            } else {
                $uid = (int)$u['id'];
                // the email is the login name, so it must not belong to another user
                $chk = $conn->prepare("SELECT id FROM users WHERE email = ? AND id <> ? LIMIT 1");
                $chk->bind_param('si', $emailValue, $uid);
                $chk->execute();
                $taken = $chk->get_result()->fetch_assoc();
                $chk->close();
                if ($taken) {
                    $error = 'This email is already used by another user.';
                } else {
                    $hash = password_hash($pw, PASSWORD_DEFAULT);
                    $camData = (string)($_POST['camera_picture'] ?? '');
                    if ($camData !== '') {
                        list($newPic, $picErr) = rp_save_camera_picture($camData, 'user_' . (int)$u['device_user_id']);
                    } else {
                        list($newPic, $picErr) = rp_save_picture('profile_picture', 'user_' . (int)$u['device_user_id']);
                    }
                    if ($picErr !== '') {
                        $error = $picErr;
                    } else {
                        if ($newPic !== null) {
                            $stmt = $conn->prepare("UPDATE users SET email = ?, password = ?, profile_picture = ? WHERE id = ?");
                            $stmt->bind_param('sssi', $emailValue, $hash, $newPic, $uid);
                        } else {
                            $stmt = $conn->prepare("UPDATE users SET email = ?, password = ? WHERE id = ?");
                            $stmt->bind_param('ssi', $emailValue, $hash, $uid);
                        }
                        $stmt->execute();
                        $stmt->close();
                        // the old picture file is deleted only if it lives in our uploads folder
                        $old = (string)($u['profile_picture'] ?? '');
                        if ($newPic !== null && $old !== '' && strpos($old, 'uploads/profile_pictures/') === 0 && strpos($old, '..') === false) {
                            @unlink(__DIR__ . '/' . $old);
                        }
                        $done = true;
                        unset($_SESSION['rp_otp']);                          // the code can be used only once
                        $_SESSION['rp_csrf'] = bin2hex(random_bytes(32));   // new token after success
                    }
                }
            }
        } catch (Throwable $e) {
            $error = 'Password reset failed. Please try again.';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Reset Password - Mines &amp; Minerals Department, Government of the Punjab</title>
    <link rel="icon" type="image/png" href="data:image/png;base64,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">
    <link rel="apple-touch-icon" href="data:image/png;base64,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">
    <style>
        :root {
            --bg1: #06140e; --bg2: #0b2a1d; --bg3: #14452f;
            --gold: #e8c547; --gold-2: #f6dc7a; --gold-deep: #c9a21f;
            --ink: #eef3ef; --muted: #a5bcae; --line: rgba(232, 197, 71, .28);
            --ok: #47d19a; --warn: #f2b84b; --bad: #ff7a63;
        }
        * { box-sizing: border-box; }
        body {
            margin: 0; min-height: 100vh; padding: 24px 14px; position: relative; overflow-x: hidden;
            display: flex; align-items: center; justify-content: center;
            font-family: 'Segoe UI', Tahoma, Arial, sans-serif; color: var(--ink);
            background-color: var(--bg1);
        }
        /* Sunrise Mining Valley picture: embedded in this file (no extra file needed), darkened so the card stays easy to read */
        body::before {
            content: ""; position: fixed; inset: 0; z-index: 0; pointer-events: none;
            background:
                linear-gradient(rgba(4, 16, 11, .30), rgba(4, 16, 11, .62)),
                url('data:image/jpeg;base64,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PqE6JiT/APl23xvnbbfG2222222222wPAjDVLJ3DpErwLHmARss7DM4k5xAe5da2HjbbbbbbfO2+dtt8bGrn3A9+B37knMhzlevLizPGABllq5VMbpOMvb/ZI92kWbB5tyD4sNFq6nhng6tE487+nfG222222222+Ntt8bbbbbbbbb4c7HXPUwHZh3MOXMrphOTbDw5hTkyt6cuT6EccydnztttvjbbbbbbbbbfO2+NgrAklsWQ5Cd2RgMqxld2jmw714cbBe0k1eGWDaGzbmltPDsr5ct+bBvFm8PCZJLMh4222223xtvjbbbbbbbbbbbfHqchd3Zbbbpz3FduRwHYEySzekFjyuWF2D5GV2Y8bbbbbbbbbbbbbbbbbbbbbbbbbO/GLh5fmxB4GkZs/Fx4WXLsbHi+GKc+rJc5J+ITk5svGBCw7sDcLUKcnjyyvjfGWSSTM8bb42222222222222Berc4jLjuC0IJzAdMBiwGLBPUuu2+BTq0+7c8bbbbbbbbbbbbbbbbbbbbbbbbbbbDnDjxrOBy/4gMD+/g4/UjpYwJ1BbPASZCZklnjLJPGWWWecskkssmJ5222222222bG6Yu0LoCSN4Tx0y822/o22222222222222222222222222223wfK7QWzfzAxi3KQK44JHLPEILP0B8D4BJk6mJMYllllklllllnlkkskkkgn9LtQ/RdMy9pcALJ683qI1yRIIzwk4LKGFuPggerbbbbbbbbbbbbbbbbbbbbbbmxhNq1bh+dMZn4uvJMf8AK7TF8pT3KtW9n9IP4tgvvxkkxJjBMTw2+CA5ObuORmqSSySyyyyyyySyTyENxrqEmzmH3SNF0UiOb00juQ1wcX3+ADyroEyH2JJrzhe58GoXhu34Hj15M2LMCxFKf/AIyy35SL3+gj8fE2jkdo1+/AeyNltPGSWSSSQ8FT8ELssTqdOs5Y8wPVlydSWWWWSWWWMzJR9SWSWeARCAe7JZdXayXqw3tXpQu8Rzb+Vp1sqwunxP/oD+18Z/84AZZZZZZZ+gZZG5A7tQHYXbE+CEd2iW5LbE3zkkkxjx1JT7pkskkkskkssssskssssssggIT3CQQxDj3CJ924R4uQCeJl2032J5QZ+8g6J8B+kB+oDJHP3vX9bW2r/SbwosIoJAid/tMg6+LPOWWWWWeGeGWWWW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') center / cover no-repeat;
        }

        .card {
            position: relative; z-index: 1; width: 100%; max-width: 480px; padding: 30px 26px 22px;
            background: linear-gradient(180deg, rgba(10, 34, 24, .80), rgba(6, 22, 15, .84));
            border: 1px solid var(--line); border-radius: 22px;
            -webkit-backdrop-filter: blur(14px); backdrop-filter: blur(14px);
            box-shadow: 0 24px 60px rgba(0, 0, 0, .5), inset 0 1px 0 rgba(255, 255, 255, .08);
            animation: rise .6s cubic-bezier(.2, .8, .2, 1) both;
        }
        .card::before {
            content: ""; position: absolute; top: 0; left: 28px; right: 28px; height: 3px; border-radius: 0 0 6px 6px;
            background: linear-gradient(90deg, transparent, var(--gold), transparent);
        }
        @keyframes rise { from { opacity: 0; transform: translateY(24px); } to { opacity: 1; transform: none; } }

        .head { text-align: center; margin-bottom: 1.3rem; }
        .logo { display: block; width: min(320px, 86%); height: auto; margin: 0 auto 1rem; filter: drop-shadow(0 2px 8px rgba(0, 0, 0, .5)); }
        h1 { margin: 0; font-size: 1.55rem; color: var(--gold); letter-spacing: .3px; }
        .head p { margin: .35rem 0 0; font-size: .86rem; color: var(--muted); }

        label { display: block; margin: 0 0 .35rem; font-size: .8rem; font-weight: 600; color: var(--muted); letter-spacing: .3px; text-transform: uppercase; }
        .field { position: relative; margin-bottom: .95rem; }
        .field > svg.lead { position: absolute; left: 13px; bottom: 13px; width: 19px; height: 19px; color: var(--gold); opacity: .85; pointer-events: none; }
        .field input {
            width: 100%; padding: .8rem 2.8rem .8rem 2.7rem; border-radius: 12px; font-size: 1rem; color: var(--ink); outline: none;
            border: 1px solid rgba(255, 255, 255, .15); background: rgba(0, 0, 0, .3);
            transition: border-color .2s, box-shadow .2s, background .2s;
        }
        .field input::placeholder { color: rgba(238, 243, 239, .38); }
        .field input:focus { border-color: var(--gold); box-shadow: 0 0 0 4px rgba(232, 197, 71, .18); background: rgba(0, 0, 0, .4); }
        .field input:disabled { cursor: not-allowed; }
        .field input[readonly] { padding-left: 1rem; background: rgba(232, 197, 71, .07); border-color: rgba(232, 197, 71, .25); color: #fff; cursor: default; box-shadow: none; }

        /* profile picture */
        .picwrap { display: flex; flex-direction: column; align-items: center; margin: 0 0 1rem; }
        .pic, .pic-empty { width: 104px; height: 104px; border-radius: 50%; border: 3px solid var(--gold); background: rgba(0, 0, 0, .3); box-shadow: 0 6px 18px rgba(0, 0, 0, .4); }
        .pic { object-fit: cover; display: block; }
        .pic[hidden], .pic-empty[hidden] { display: none; }
        .pic-empty { border-style: dashed; border-color: var(--line); }
        .picbtn { display: inline-block; margin: .7rem 0 0; padding: .45rem 1rem; border-radius: 999px; cursor: pointer; font-size: .82rem; font-weight: 700; letter-spacing: .2px; text-transform: none; color: var(--gold-2); background: rgba(232, 197, 71, .08); border: 1px solid var(--line); transition: background .2s, opacity .3s; }
        .picbtn:hover { background: rgba(232, 197, 71, .18); }
        .picbtn.locked { opacity: .4; cursor: not-allowed; pointer-events: none; }
        /* picture source dialog (Computer / Laptop camera / Mobile camera) */
        button.picbtn { font-family: inherit; }
        .picmodal { position: fixed; inset: 0; z-index: 50; display: flex; align-items: center; justify-content: center; padding: 16px; background: rgba(0, 0, 0, .62); }
        .picmodal[hidden] { display: none; }
        .picdlg { width: 100%; max-width: 380px; padding: 20px 18px 16px; border-radius: 18px; color: var(--ink); font-family: 'Segoe UI', Tahoma, Arial, sans-serif;
                  background: linear-gradient(180deg, rgba(10, 34, 24, .98), rgba(6, 22, 15, .99)); border: 1px solid var(--line); box-shadow: 0 24px 60px rgba(0, 0, 0, .6); }
        .picdlg h3 { margin: 0 0 .5rem; font-size: 1rem; color: var(--gold); }
        .picdlg .btn { margin-top: .65rem; }
        .picdlg .btn.sm { padding: .6rem; font-size: .88rem; font-weight: 600; }
        .picdlg video { display: block; width: 100%; max-height: 55vh; margin-top: .6rem; border-radius: 12px; background: #000; }
        label.btn { text-transform: none; color: #10261b; font-size: 1rem; margin-bottom: 0; }
        .offscreen { position: fixed; left: -9999px; width: 1px; height: 1px; opacity: 0; }
        #qrBox { width: 220px; margin: .7rem auto; padding: 8px; background: #fff; border-radius: 10px; }
        #qrBox img { display: block; width: 100%; height: auto; image-rendering: pixelated; }
        #qrUrl { width: 100%; padding: .45rem; border-radius: 8px; border: 1px solid var(--line); background: rgba(0, 0, 0, .3); color: var(--ink); font-size: .72rem; }
        .picnote { margin: .35rem 0 0; font-size: .75rem; color: var(--muted); text-align: center; }

        .editable { color: var(--gold-2); font-weight: 500; text-transform: none; letter-spacing: 0; }

        .spinner {
            position: absolute; right: 14px; bottom: 14px; width: 18px; height: 18px; border-radius: 50%;
            border: 2px solid rgba(232, 197, 71, .25); border-top-color: var(--gold); opacity: 0; transition: opacity .15s;
        }
        .spinner.on { opacity: 1; animation: spin .7s linear infinite; }
        @keyframes spin { to { transform: rotate(360deg); } }

        .hint { min-height: 1.1rem; margin: -.4rem 0 .8rem; font-size: .82rem; color: var(--muted); }
        .hint.ok { color: var(--ok); } .hint.err { color: var(--bad); }

        /* user information (filled in automatically) */
        .profile { margin: .2rem 0 1.1rem; padding: 14px 14px 4px; border-radius: 16px; border: 1px dashed var(--line); background: rgba(0, 0, 0, .18); animation: rise .45s cubic-bezier(.2, .8, .2, 1) both; }
        .profile[hidden] { display: none; }
        .profile .title { display: flex; align-items: center; gap: .5rem; margin: 0 0 .8rem; font-size: .8rem; font-weight: 700; color: var(--gold); letter-spacing: .6px; text-transform: uppercase; }
        .profile .title svg { width: 16px; height: 16px; }
        .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 0 .8rem; }
        .span2 { grid-column: 1 / -1; }
        .tags { display: block; margin-bottom: .95rem; }
        .roleline { display: flex; align-items: center; gap: .6rem; margin: -.2rem 0 1rem; font-size: .9rem; color: var(--muted); }
        .roleline[hidden], #devWrap[hidden] { display: none; }
        .badge { display: inline-flex; align-items: center; gap: .4rem; padding: .38rem .85rem; border-radius: 999px; font-weight: 700; font-size: .84rem; border: 1px solid transparent; }
        .badge::before { content: ""; width: 8px; height: 8px; border-radius: 50%; background: currentColor; }
        .role-admin    { color: var(--gold); background: rgba(232, 197, 71, .12); border-color: rgba(232, 197, 71, .45); }
        .role-employee { color: #6fe0c0; background: rgba(111, 224, 192, .1); border-color: rgba(111, 224, 192, .4); }
        .st-ok   { color: var(--ok);   background: rgba(71, 209, 154, .1); border-color: rgba(71, 209, 154, .4); }
        .st-warn { color: var(--warn); background: rgba(242, 184, 75, .1); border-color: rgba(242, 184, 75, .4); }
        .st-bad  { color: var(--bad);  background: rgba(255, 122, 99, .1); border-color: rgba(255, 122, 99, .4); }

        /* password part */
        .pw { transition: opacity .3s, filter .3s; }
        .pw.locked { opacity: .4; filter: grayscale(.4); pointer-events: none; }
        .eye { position: absolute; right: 6px; bottom: 5px; width: 38px; height: 38px; border: 0; border-radius: 10px; background: none; color: var(--muted); cursor: pointer; display: flex; align-items: center; justify-content: center; }
        .eye:hover { color: var(--gold); }
        .eye svg { width: 20px; height: 20px; }
        .meter { display: flex; gap: 5px; margin: -.3rem 0 .3rem; }
        .meter i { flex: 1; height: 5px; border-radius: 4px; background: rgba(255, 255, 255, .12); transition: background .25s; }
        .meter.s1 i:nth-child(-n+1) { background: var(--bad); }
        .meter.s2 i:nth-child(-n+2) { background: var(--warn); }
        .meter.s3 i:nth-child(-n+3) { background: #b6d94c; }
        .meter.s4 i:nth-child(-n+4) { background: var(--ok); }
        .meter-text { display: flex; justify-content: space-between; margin-bottom: .9rem; font-size: .78rem; color: var(--muted); }

        .btn {
            display: block; width: 100%; padding: .95rem; border: 0; border-radius: 12px; cursor: pointer; text-align: center; text-decoration: none;
            font-size: 1rem; font-weight: 800; letter-spacing: .3px; color: #10261b;
            background: linear-gradient(135deg, var(--gold-2), var(--gold) 50%, var(--gold-deep));
            box-shadow: 0 10px 22px rgba(232, 197, 71, .25); transition: transform .15s, box-shadow .15s, opacity .2s;
        }
        .btn:hover:not(:disabled) { transform: translateY(-2px); box-shadow: 0 14px 28px rgba(232, 197, 71, .35); }
        .btn:disabled { opacity: .4; cursor: not-allowed; box-shadow: none; }

        /* email verification box */
        .otp { margin: 0 0 1.1rem; padding: 14px 14px 6px; border-radius: 16px; border: 1px dashed var(--line); background: rgba(0, 0, 0, .18); }
        .otp[hidden], .otp [hidden] { display: none; }
        .otp .title { display: flex; align-items: center; gap: .5rem; margin: 0 0 .6rem; font-size: .8rem; font-weight: 700; color: var(--gold); letter-spacing: .6px; text-transform: uppercase; }
        .otp .title svg { width: 16px; height: 16px; }
        .otp .note { margin: 0 0 .8rem; font-size: .84rem; color: var(--muted); }
        .otp .field input { padding-left: 1rem; text-align: center; font-size: 1.35rem; letter-spacing: .45em; font-weight: 700; }
        .otp .hint { margin: .6rem 0 .6rem; }
        .btn.ghost { color: var(--gold-2); background: rgba(232, 197, 71, .08); border: 1px solid var(--line); box-shadow: none; }
        .btn.ghost:hover:not(:disabled) { background: rgba(232, 197, 71, .16); box-shadow: none; }
        .btn + .btn, .field + .btn { margin-top: .2rem; }
        .alert { margin: 0 0 1rem; padding: .75rem .95rem; border-radius: 12px; font-size: .9rem; color: #ffd9d2; background: rgba(255, 122, 99, .14); border: 1px solid rgba(255, 122, 99, .45); }
        .back { margin: 1.1rem 0 0; text-align: center; font-size: .9rem; }
        .back a { color: var(--gold-2); text-decoration: none; }
        .back a:hover { text-decoration: underline; }

        .success { text-align: center; padding: .4rem 0 .2rem; }
        .check { width: 82px; height: 82px; margin: 0 auto 1rem; border-radius: 50%; display: flex; align-items: center; justify-content: center; color: #0b2a1d; background: linear-gradient(145deg, #7ff0c4, var(--ok)); box-shadow: 0 10px 28px rgba(71, 209, 154, .4); animation: pop .55s cubic-bezier(.2, 1.4, .4, 1) both; }
        .check svg { width: 44px; height: 44px; }
        @keyframes pop { from { transform: scale(.3); opacity: 0; } to { transform: scale(1); opacity: 1; } }
        .success h2 { margin: 0 0 .4rem; color: var(--gold); }
        .success p { margin: 0 0 1.2rem; color: var(--muted); font-size: .92rem; }

        @media (max-width: 440px) {
            .card { padding: 26px 18px 20px; }
            .grid2 { grid-template-columns: 1fr; }
        }
        @media (prefers-reduced-motion: reduce) { * { animation: none !important; transition: none !important; } }
    </style>
</head>
<body>
<div class="card">

    <div class="head">
        <img class="logo" src="data:image/png;base64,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" alt="Mines &amp; Minerals Department, Government of the Punjab">
        <h1>Reset Password</h1>
        <p>Online Attendance Monitoring System</p>
    </div>

<?php if ($done): ?>

    <div class="success">
        <div class="check">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>
        </div>
        <h2>Password Updated</h2>
        <p>Your password, email and picture have been saved. You can now log in with your email and new password.</p>
        <a class="btn" href="login.php">Go to Login</a>
        <p style="margin:.9rem 0 0;font-size:.82rem">Taking you to the login page in <span id="count">5</span> seconds...</p>
    </div>
    <script>
        (function () {
            var n = 5, el = document.getElementById('count');
            setInterval(function () {
                n--;
                if (n <= 0) { location.href = 'login.php'; }
                else { el.textContent = n; }
            }, 1000);
        })();
    </script>

<?php else: ?>

    <?php if ($error): ?>
        <div class="alert" role="alert"><?php echo rp_h($error); ?></div>
    <?php endif; ?>

    <form method="POST" id="resetForm" autocomplete="off" enctype="multipart/form-data">
        <input type="hidden" name="action" value="reset">
        <input type="hidden" name="csrf" id="csrf" value="<?php echo rp_h($csrf); ?>">

        <!-- 1. Your email: it tells whether the account is an admin or an employee -->
        <div class="field">
            <label for="lookupEmail">Your Email</label>
            <svg class="lead" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M3.5 7l8.5 6 8.5-6"/></svg>
            <input type="email" id="lookupEmail" maxlength="255" autocomplete="email" required autofocus
                   placeholder="Enter your registered email address">
            <span class="spinner" id="spinner"></span>
        </div>
        <div class="hint" id="emailMsg" aria-live="polite"></div>
        <div class="roleline" id="roleLine" hidden>
            <span>You are</span> <span class="badge" id="roleBadge"></span>
        </div>

        <!-- 2. Device User ID (filled in automatically for an admin) -->
        <div id="devWrap" hidden>
            <div class="field">
                <label for="devId">Device User ID</label>
                <input type="text" id="devId" name="device_user_id" inputmode="numeric" maxlength="10" required readonly tabindex="-1"
                       value="<?php echo rp_h($devValue); ?>">
            </div>
            <div class="hint" id="lookupMsg" aria-live="polite"></div>
        </div>

        <!-- 3. User information (filled in automatically, cannot be edited) -->
        <div class="profile" id="profile" hidden>
            <p class="title">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>
                Your information
            </p>
            <div class="grid2">
                <div class="field">
                    <label for="pName">Name</label>
                    <input type="text" id="pName" readonly tabindex="-1">
                </div>
                <div class="field">
                    <label for="pDept">Department</label>
                    <input type="text" id="pDept" readonly tabindex="-1">
                </div>
                <div class="field span2">
                    <label for="pEmail">Email <span class="editable">(you can change it)</span></label>
                    <svg class="lead" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M3.5 7l8.5 6 8.5-6"/></svg>
                    <input type="email" id="pEmail" name="email" maxlength="255" autocomplete="email" disabled required
                           placeholder="Enter your email address" value="<?php echo rp_h($emailValue); ?>">
                </div>
                <div class="tags">
                    <label>Role</label>
                    <span class="badge" id="pRole"></span>
                </div>
                <div class="tags">
                    <label>Status</label>
                    <span class="badge" id="pStatus"></span>
                </div>
            </div>
        </div>

        <!-- 2b. Email verification code (the password part opens only after this) -->
        <div class="otp" id="otpBox" hidden>
            <p class="title">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M3.5 7l8.5 6 8.5-6"/></svg>
                Email verification
            </p>
            <p class="note" id="otpNote">To protect your account, we will send a <?php echo (int)OTP_LENGTH; ?>-digit code to your <b>registered</b> email address (the one saved in the system, not a new one typed above). The new email is saved only after verification.</p>
            <button type="button" class="btn ghost" id="sendOtpBtn">Send Verification Code</button>
            <div id="otpEntry" hidden>
                <div class="field" style="margin-top:.9rem">
                    <label for="otpCode">Verification Code</label>
                    <input type="text" id="otpCode" inputmode="numeric" maxlength="<?php echo (int)OTP_LENGTH; ?>" autocomplete="one-time-code" placeholder="<?php echo str_repeat('&bull;', (int)OTP_LENGTH); ?>">
                </div>
                <button type="button" class="btn" id="verifyOtpBtn" disabled>Verify Code</button>
            </div>
            <div class="hint" id="otpMsg" aria-live="polite"></div>
        </div>

        <!-- Profile picture: shown when the user has one, can be changed before the password (saved with the Update button) -->
        <div class="otp" id="picBox" hidden>
            <p class="title">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="2"/><path d="M21 16l-5-5-8 8"/></svg>
                Profile picture
            </p>
            <div class="picwrap">
                <img class="pic" id="pPic" alt="Profile picture" hidden>
                <div class="pic-empty" id="pPicEmpty"></div>
                <input type="file" id="pPicFile" name="profile_picture" accept="image/jpeg,image/png,image/webp,image/gif" hidden disabled>
                <input type="hidden" id="camData" name="camera_picture" value="">
                <button type="button" class="picbtn" id="picBtn">Upload Picture</button>
                <p class="picnote" id="picNote">Optional. JPG, PNG, WEBP or GIF, max 2 MB. It is saved when you press Update.</p>
            </div>
        </div>

        <!-- 3. New password (only this can be changed) -->
        <div class="pw locked" id="pwBox">
            <div class="field">
                <label for="pw1">New Password</label>
                <svg class="lead" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>
                <input type="password" id="pw1" name="password" autocomplete="new-password" disabled required
                       maxlength="<?php echo (int)MAX_PASSWORD_LENGTH; ?>" placeholder="At least <?php echo (int)MIN_PASSWORD_LENGTH; ?> characters">
                <button type="button" class="eye" data-target="pw1" aria-label="Show password" title="Show / hide password">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>
                </button>
            </div>
            <div class="meter" id="meter"><i></i><i></i><i></i><i></i></div>
            <div class="meter-text"><span id="meterLabel">Password strength</span><span><?php echo (int)MIN_PASSWORD_LENGTH; ?>+ characters</span></div>

            <div class="field">
                <label for="pw2">Confirm Password</label>
                <svg class="lead" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>
                <input type="password" id="pw2" name="confirm" autocomplete="new-password" disabled required
                       maxlength="<?php echo (int)MAX_PASSWORD_LENGTH; ?>" placeholder="Type the password again">
                <button type="button" class="eye" data-target="pw2" aria-label="Show password" title="Show / hide password">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>
                </button>
            </div>
            <div class="hint" id="matchMsg" aria-live="polite"></div>
        </div>

        <button type="submit" class="btn" id="submitBtn" disabled>Update Password</button>
    </form>

    <p class="back"><a href="login.php">&larr; Back to Login</a></p>

    <div id="picUi">
        <div class="picmodal" id="picModal" hidden role="dialog" aria-modal="true" aria-labelledby="picModalTitle">
            <div class="picdlg">
                <h3 id="picModalTitle">Picture kahan se lagani hai?</h3>
                <button type="button" class="btn ghost" id="optFile">Computer se (file)</button>
                <button type="button" class="btn ghost" id="optWebcam">Laptop / USB Camera se</button>
                <label for="pPicMobile" class="btn ghost" id="optMobile">Mobile Camera se</label>
                <button type="button" class="btn ghost sm" id="optCancel">Cancel</button>
            </div>
        </div>
        <div class="picmodal" id="camModal" hidden role="dialog" aria-modal="true" aria-label="Camera">
            <div class="picdlg">
                <h3>Laptop / USB Camera</h3>
                <video id="camVideo" autoplay playsinline muted></video>
                <p class="hint err" id="camMsg" style="margin:.6rem 0 0"></p>
                <button type="button" class="btn" id="camSnap" disabled>Photo lein</button>
                <button type="button" class="btn ghost sm" id="camCancel">Cancel</button>
            </div>
        </div>
        <div class="picmodal" id="qrModal" hidden role="dialog" aria-modal="true" aria-label="Mobile camera QR code">
            <div class="picdlg">
                <h3>Mobile se QR code scan karein</h3>
                <p class="picnote">Phone aur computer ek hi Wi-Fi par hone chahiye.</p>
                <div id="qrBox"></div>
                <input type="text" id="qrUrl" aria-label="Phone link">
                <p class="hint" id="qrMsg" style="margin:.6rem 0 0;text-align:center"></p>
                <button type="button" class="btn ghost sm" id="qrCancel">Cancel</button>
            </div>
        </div>
        <input type="file" id="pPicMobile" class="offscreen" accept="image/*" capture="user" tabindex="-1">
    </div>

    <!-- QR code library: qrcode-generator by Kazuhiko Arase (MIT license), included so no internet is needed -->
    <script>
//---------------------------------------------------------------------
//
// QR Code Generator for JavaScript
//
// Copyright (c) 2009 Kazuhiko Arase
//
// URL: http://www.d-project.com/
//
// Licensed under the MIT license:
//  http://www.opensource.org/licenses/mit-license.php
//
// The word 'QR Code' is registered trademark of
// DENSO WAVE INCORPORATED
//  http://www.denso-wave.com/qrcode/faqpatent-e.html
//
//---------------------------------------------------------------------

var qrcode = function() {

  //---------------------------------------------------------------------
  // qrcode
  //---------------------------------------------------------------------

  /**
   * qrcode
   * @param typeNumber 1 to 40
   * @param errorCorrectionLevel 'L','M','Q','H'
   */
  var qrcode = function(typeNumber, errorCorrectionLevel) {

    var PAD0 = 0xEC;
    var PAD1 = 0x11;

    var _typeNumber = typeNumber;
    var _errorCorrectionLevel = QRErrorCorrectionLevel[errorCorrectionLevel];
    var _modules = null;
    var _moduleCount = 0;
    var _dataCache = null;
    var _dataList = [];

    var _this = {};

    var makeImpl = function(test, maskPattern) {

      _moduleCount = _typeNumber * 4 + 17;
      _modules = function(moduleCount) {
        var modules = new Array(moduleCount);
        for (var row = 0; row < moduleCount; row += 1) {
          modules[row] = new Array(moduleCount);
          for (var col = 0; col < moduleCount; col += 1) {
            modules[row][col] = null;
          }
        }
        return modules;
      }(_moduleCount);

      setupPositionProbePattern(0, 0);
      setupPositionProbePattern(_moduleCount - 7, 0);
      setupPositionProbePattern(0, _moduleCount - 7);
      setupPositionAdjustPattern();
      setupTimingPattern();
      setupTypeInfo(test, maskPattern);

      if (_typeNumber >= 7) {
        setupTypeNumber(test);
      }

      if (_dataCache == null) {
        _dataCache = createData(_typeNumber, _errorCorrectionLevel, _dataList);
      }

      mapData(_dataCache, maskPattern);
    };

    var setupPositionProbePattern = function(row, col) {

      for (var r = -1; r <= 7; r += 1) {

        if (row + r <= -1 || _moduleCount <= row + r) continue;

        for (var c = -1; c <= 7; c += 1) {

          if (col + c <= -1 || _moduleCount <= col + c) continue;

          if ( (0 <= r && r <= 6 && (c == 0 || c == 6) )
              || (0 <= c && c <= 6 && (r == 0 || r == 6) )
              || (2 <= r && r <= 4 && 2 <= c && c <= 4) ) {
            _modules[row + r][col + c] = true;
          } else {
            _modules[row + r][col + c] = false;
          }
        }
      }
    };

    var getBestMaskPattern = function() {

      var minLostPoint = 0;
      var pattern = 0;

      for (var i = 0; i < 8; i += 1) {

        makeImpl(true, i);

        var lostPoint = QRUtil.getLostPoint(_this);

        if (i == 0 || minLostPoint > lostPoint) {
          minLostPoint = lostPoint;
          pattern = i;
        }
      }

      return pattern;
    };

    var setupTimingPattern = function() {

      for (var r = 8; r < _moduleCount - 8; r += 1) {
        if (_modules[r][6] != null) {
          continue;
        }
        _modules[r][6] = (r % 2 == 0);
      }

      for (var c = 8; c < _moduleCount - 8; c += 1) {
        if (_modules[6][c] != null) {
          continue;
        }
        _modules[6][c] = (c % 2 == 0);
      }
    };

    var setupPositionAdjustPattern = function() {

      var pos = QRUtil.getPatternPosition(_typeNumber);

      for (var i = 0; i < pos.length; i += 1) {

        for (var j = 0; j < pos.length; j += 1) {

          var row = pos[i];
          var col = pos[j];

          if (_modules[row][col] != null) {
            continue;
          }

          for (var r = -2; r <= 2; r += 1) {

            for (var c = -2; c <= 2; c += 1) {

              if (r == -2 || r == 2 || c == -2 || c == 2
                  || (r == 0 && c == 0) ) {
                _modules[row + r][col + c] = true;
              } else {
                _modules[row + r][col + c] = false;
              }
            }
          }
        }
      }
    };

    var setupTypeNumber = function(test) {

      var bits = QRUtil.getBCHTypeNumber(_typeNumber);

      for (var i = 0; i < 18; i += 1) {
        var mod = (!test && ( (bits >> i) & 1) == 1);
        _modules[Math.floor(i / 3)][i % 3 + _moduleCount - 8 - 3] = mod;
      }

      for (var i = 0; i < 18; i += 1) {
        var mod = (!test && ( (bits >> i) & 1) == 1);
        _modules[i % 3 + _moduleCount - 8 - 3][Math.floor(i / 3)] = mod;
      }
    };

    var setupTypeInfo = function(test, maskPattern) {

      var data = (_errorCorrectionLevel << 3) | maskPattern;
      var bits = QRUtil.getBCHTypeInfo(data);

      // vertical
      for (var i = 0; i < 15; i += 1) {

        var mod = (!test && ( (bits >> i) & 1) == 1);

        if (i < 6) {
          _modules[i][8] = mod;
        } else if (i < 8) {
          _modules[i + 1][8] = mod;
        } else {
          _modules[_moduleCount - 15 + i][8] = mod;
        }
      }

      // horizontal
      for (var i = 0; i < 15; i += 1) {

        var mod = (!test && ( (bits >> i) & 1) == 1);

        if (i < 8) {
          _modules[8][_moduleCount - i - 1] = mod;
        } else if (i < 9) {
          _modules[8][15 - i - 1 + 1] = mod;
        } else {
          _modules[8][15 - i - 1] = mod;
        }
      }

      // fixed module
      _modules[_moduleCount - 8][8] = (!test);
    };

    var mapData = function(data, maskPattern) {

      var inc = -1;
      var row = _moduleCount - 1;
      var bitIndex = 7;
      var byteIndex = 0;
      var maskFunc = QRUtil.getMaskFunction(maskPattern);

      for (var col = _moduleCount - 1; col > 0; col -= 2) {

        if (col == 6) col -= 1;

        while (true) {

          for (var c = 0; c < 2; c += 1) {

            if (_modules[row][col - c] == null) {

              var dark = false;

              if (byteIndex < data.length) {
                dark = ( ( (data[byteIndex] >>> bitIndex) & 1) == 1);
              }

              var mask = maskFunc(row, col - c);

              if (mask) {
                dark = !dark;
              }

              _modules[row][col - c] = dark;
              bitIndex -= 1;

              if (bitIndex == -1) {
                byteIndex += 1;
                bitIndex = 7;
              }
            }
          }

          row += inc;

          if (row < 0 || _moduleCount <= row) {
            row -= inc;
            inc = -inc;
            break;
          }
        }
      }
    };

    var createBytes = function(buffer, rsBlocks) {

      var offset = 0;

      var maxDcCount = 0;
      var maxEcCount = 0;

      var dcdata = new Array(rsBlocks.length);
      var ecdata = new Array(rsBlocks.length);

      for (var r = 0; r < rsBlocks.length; r += 1) {

        var dcCount = rsBlocks[r].dataCount;
        var ecCount = rsBlocks[r].totalCount - dcCount;

        maxDcCount = Math.max(maxDcCount, dcCount);
        maxEcCount = Math.max(maxEcCount, ecCount);

        dcdata[r] = new Array(dcCount);

        for (var i = 0; i < dcdata[r].length; i += 1) {
          dcdata[r][i] = 0xff & buffer.getBuffer()[i + offset];
        }
        offset += dcCount;

        var rsPoly = QRUtil.getErrorCorrectPolynomial(ecCount);
        var rawPoly = qrPolynomial(dcdata[r], rsPoly.getLength() - 1);

        var modPoly = rawPoly.mod(rsPoly);
        ecdata[r] = new Array(rsPoly.getLength() - 1);
        for (var i = 0; i < ecdata[r].length; i += 1) {
          var modIndex = i + modPoly.getLength() - ecdata[r].length;
          ecdata[r][i] = (modIndex >= 0)? modPoly.getAt(modIndex) : 0;
        }
      }

      var totalCodeCount = 0;
      for (var i = 0; i < rsBlocks.length; i += 1) {
        totalCodeCount += rsBlocks[i].totalCount;
      }

      var data = new Array(totalCodeCount);
      var index = 0;

      for (var i = 0; i < maxDcCount; i += 1) {
        for (var r = 0; r < rsBlocks.length; r += 1) {
          if (i < dcdata[r].length) {
            data[index] = dcdata[r][i];
            index += 1;
          }
        }
      }

      for (var i = 0; i < maxEcCount; i += 1) {
        for (var r = 0; r < rsBlocks.length; r += 1) {
          if (i < ecdata[r].length) {
            data[index] = ecdata[r][i];
            index += 1;
          }
        }
      }

      return data;
    };

    var createData = function(typeNumber, errorCorrectionLevel, dataList) {

      var rsBlocks = QRRSBlock.getRSBlocks(typeNumber, errorCorrectionLevel);

      var buffer = qrBitBuffer();

      for (var i = 0; i < dataList.length; i += 1) {
        var data = dataList[i];
        buffer.put(data.getMode(), 4);
        buffer.put(data.getLength(), QRUtil.getLengthInBits(data.getMode(), typeNumber) );
        data.write(buffer);
      }

      // calc num max data.
      var totalDataCount = 0;
      for (var i = 0; i < rsBlocks.length; i += 1) {
        totalDataCount += rsBlocks[i].dataCount;
      }

      if (buffer.getLengthInBits() > totalDataCount * 8) {
        throw 'code length overflow. ('
          + buffer.getLengthInBits()
          + '>'
          + totalDataCount * 8
          + ')';
      }

      // end code
      if (buffer.getLengthInBits() + 4 <= totalDataCount * 8) {
        buffer.put(0, 4);
      }

      // padding
      while (buffer.getLengthInBits() % 8 != 0) {
        buffer.putBit(false);
      }

      // padding
      while (true) {

        if (buffer.getLengthInBits() >= totalDataCount * 8) {
          break;
        }
        buffer.put(PAD0, 8);

        if (buffer.getLengthInBits() >= totalDataCount * 8) {
          break;
        }
        buffer.put(PAD1, 8);
      }

      return createBytes(buffer, rsBlocks);
    };

    _this.addData = function(data, mode) {

      mode = mode || 'Byte';

      var newData = null;

      switch(mode) {
      case 'Numeric' :
        newData = qrNumber(data);
        break;
      case 'Alphanumeric' :
        newData = qrAlphaNum(data);
        break;
      case 'Byte' :
        newData = qr8BitByte(data);
        break;
      case 'Kanji' :
        newData = qrKanji(data);
        break;
      default :
        throw 'mode:' + mode;
      }

      _dataList.push(newData);
      _dataCache = null;
    };

    _this.isDark = function(row, col) {
      if (row < 0 || _moduleCount <= row || col < 0 || _moduleCount <= col) {
        throw row + ',' + col;
      }
      return _modules[row][col];
    };

    _this.getModuleCount = function() {
      return _moduleCount;
    };

    _this.make = function() {
      if (_typeNumber < 1) {
        var typeNumber = 1;

        for (; typeNumber < 40; typeNumber++) {
          var rsBlocks = QRRSBlock.getRSBlocks(typeNumber, _errorCorrectionLevel);
          var buffer = qrBitBuffer();

          for (var i = 0; i < _dataList.length; i++) {
            var data = _dataList[i];
            buffer.put(data.getMode(), 4);
            buffer.put(data.getLength(), QRUtil.getLengthInBits(data.getMode(), typeNumber) );
            data.write(buffer);
          }

          var totalDataCount = 0;
          for (var i = 0; i < rsBlocks.length; i++) {
            totalDataCount += rsBlocks[i].dataCount;
          }

          if (buffer.getLengthInBits() <= totalDataCount * 8) {
            break;
          }
        }

        _typeNumber = typeNumber;
      }

      makeImpl(false, getBestMaskPattern() );
    };

    _this.createTableTag = function(cellSize, margin) {

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      var qrHtml = '';

      qrHtml += '<table style="';
      qrHtml += ' border-width: 0px; border-style: none;';
      qrHtml += ' border-collapse: collapse;';
      qrHtml += ' padding: 0px; margin: ' + margin + 'px;';
      qrHtml += '">';
      qrHtml += '<tbody>';

      for (var r = 0; r < _this.getModuleCount(); r += 1) {

        qrHtml += '<tr>';

        for (var c = 0; c < _this.getModuleCount(); c += 1) {
          qrHtml += '<td style="';
          qrHtml += ' border-width: 0px; border-style: none;';
          qrHtml += ' border-collapse: collapse;';
          qrHtml += ' padding: 0px; margin: 0px;';
          qrHtml += ' width: ' + cellSize + 'px;';
          qrHtml += ' height: ' + cellSize + 'px;';
          qrHtml += ' background-color: ';
          qrHtml += _this.isDark(r, c)? '#000000' : '#ffffff';
          qrHtml += ';';
          qrHtml += '"/>';
        }

        qrHtml += '</tr>';
      }

      qrHtml += '</tbody>';
      qrHtml += '</table>';

      return qrHtml;
    };

    _this.createSvgTag = function(cellSize, margin, alt, title) {

      var opts = {};
      if (typeof arguments[0] == 'object') {
        // Called by options.
        opts = arguments[0];
        // overwrite cellSize and margin.
        cellSize = opts.cellSize;
        margin = opts.margin;
        alt = opts.alt;
        title = opts.title;
      }

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      // Compose alt property surrogate
      alt = (typeof alt === 'string') ? {text: alt} : alt || {};
      alt.text = alt.text || null;
      alt.id = (alt.text) ? alt.id || 'qrcode-description' : null;

      // Compose title property surrogate
      title = (typeof title === 'string') ? {text: title} : title || {};
      title.text = title.text || null;
      title.id = (title.text) ? title.id || 'qrcode-title' : null;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var c, mc, r, mr, qrSvg='', rect;

      rect = 'l' + cellSize + ',0 0,' + cellSize +
        ' -' + cellSize + ',0 0,-' + cellSize + 'z ';

      qrSvg += '<svg version="1.1" xmlns="http://www.w3.org/2000/svg"';
      qrSvg += !opts.scalable ? ' width="' + size + 'px" height="' + size + 'px"' : '';
      qrSvg += ' viewBox="0 0 ' + size + ' ' + size + '" ';
      qrSvg += ' preserveAspectRatio="xMinYMin meet"';
      qrSvg += (title.text || alt.text) ? ' role="img" aria-labelledby="' +
          escapeXml([title.id, alt.id].join(' ').trim() ) + '"' : '';
      qrSvg += '>';
      qrSvg += (title.text) ? '<title id="' + escapeXml(title.id) + '">' +
          escapeXml(title.text) + '</title>' : '';
      qrSvg += (alt.text) ? '<description id="' + escapeXml(alt.id) + '">' +
          escapeXml(alt.text) + '</description>' : '';
      qrSvg += '<rect width="100%" height="100%" fill="white" cx="0" cy="0"/>';
      qrSvg += '<path d="';

      for (r = 0; r < _this.getModuleCount(); r += 1) {
        mr = r * cellSize + margin;
        for (c = 0; c < _this.getModuleCount(); c += 1) {
          if (_this.isDark(r, c) ) {
            mc = c*cellSize+margin;
            qrSvg += 'M' + mc + ',' + mr + rect;
          }
        }
      }

      qrSvg += '" stroke="transparent" fill="black"/>';
      qrSvg += '</svg>';

      return qrSvg;
    };

    _this.createDataURL = function(cellSize, margin) {

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var min = margin;
      var max = size - margin;

      return createDataURL(size, size, function(x, y) {
        if (min <= x && x < max && min <= y && y < max) {
          var c = Math.floor( (x - min) / cellSize);
          var r = Math.floor( (y - min) / cellSize);
          return _this.isDark(r, c)? 0 : 1;
        } else {
          return 1;
        }
      } );
    };

    _this.createImgTag = function(cellSize, margin, alt) {

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;

      var img = '';
      img += '<img';
      img += '\u0020src="';
      img += _this.createDataURL(cellSize, margin);
      img += '"';
      img += '\u0020width="';
      img += size;
      img += '"';
      img += '\u0020height="';
      img += size;
      img += '"';
      if (alt) {
        img += '\u0020alt="';
        img += escapeXml(alt);
        img += '"';
      }
      img += '/>';

      return img;
    };

    var escapeXml = function(s) {
      var escaped = '';
      for (var i = 0; i < s.length; i += 1) {
        var c = s.charAt(i);
        switch(c) {
        case '<': escaped += '&lt;'; break;
        case '>': escaped += '&gt;'; break;
        case '&': escaped += '&amp;'; break;
        case '"': escaped += '&quot;'; break;
        default : escaped += c; break;
        }
      }
      return escaped;
    };

    var _createHalfASCII = function(margin) {
      var cellSize = 1;
      margin = (typeof margin == 'undefined')? cellSize * 2 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var min = margin;
      var max = size - margin;

      var y, x, r1, r2, p;

      var blocks = {
        '██': '█',
        '█ ': '▀',
        ' █': '▄',
        '  ': ' '
      };

      var blocksLastLineNoMargin = {
        '██': '▀',
        '█ ': '▀',
        ' █': ' ',
        '  ': ' '
      };

      var ascii = '';
      for (y = 0; y < size; y += 2) {
        r1 = Math.floor((y - min) / cellSize);
        r2 = Math.floor((y + 1 - min) / cellSize);
        for (x = 0; x < size; x += 1) {
          p = '█';

          if (min <= x && x < max && min <= y && y < max && _this.isDark(r1, Math.floor((x - min) / cellSize))) {
            p = ' ';
          }

          if (min <= x && x < max && min <= y+1 && y+1 < max && _this.isDark(r2, Math.floor((x - min) / cellSize))) {
            p += ' ';
          }
          else {
            p += '█';
          }

          // Output 2 characters per pixel, to create full square. 1 character per pixels gives only half width of square.
          ascii += (margin < 1 && y+1 >= max) ? blocksLastLineNoMargin[p] : blocks[p];
        }

        ascii += '\n';
      }

      if (size % 2 && margin > 0) {
        return ascii.substring(0, ascii.length - size - 1) + Array(size+1).join('▀');
      }

      return ascii.substring(0, ascii.length-1);
    };

    _this.createASCII = function(cellSize, margin) {
      cellSize = cellSize || 1;

      if (cellSize < 2) {
        return _createHalfASCII(margin);
      }

      cellSize -= 1;
      margin = (typeof margin == 'undefined')? cellSize * 2 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var min = margin;
      var max = size - margin;

      var y, x, r, p;

      var white = Array(cellSize+1).join('██');
      var black = Array(cellSize+1).join('  ');

      var ascii = '';
      var line = '';
      for (y = 0; y < size; y += 1) {
        r = Math.floor( (y - min) / cellSize);
        line = '';
        for (x = 0; x < size; x += 1) {
          p = 1;

          if (min <= x && x < max && min <= y && y < max && _this.isDark(r, Math.floor((x - min) / cellSize))) {
            p = 0;
          }

          // Output 2 characters per pixel, to create full square. 1 character per pixels gives only half width of square.
          line += p ? white : black;
        }

        for (r = 0; r < cellSize; r += 1) {
          ascii += line + '\n';
        }
      }

      return ascii.substring(0, ascii.length-1);
    };

    _this.renderTo2dContext = function(context, cellSize) {
      cellSize = cellSize || 2;
      var length = _this.getModuleCount();
      for (var row = 0; row < length; row++) {
        for (var col = 0; col < length; col++) {
          context.fillStyle = _this.isDark(row, col) ? 'black' : 'white';
          context.fillRect(row * cellSize, col * cellSize, cellSize, cellSize);
        }
      }
    }

    return _this;
  };

  //---------------------------------------------------------------------
  // qrcode.stringToBytes
  //---------------------------------------------------------------------

  qrcode.stringToBytesFuncs = {
    'default' : function(s) {
      var bytes = [];
      for (var i = 0; i < s.length; i += 1) {
        var c = s.charCodeAt(i);
        bytes.push(c & 0xff);
      }
      return bytes;
    }
  };

  qrcode.stringToBytes = qrcode.stringToBytesFuncs['default'];

  //---------------------------------------------------------------------
  // qrcode.createStringToBytes
  //---------------------------------------------------------------------

  /**
   * @param unicodeData base64 string of byte array.
   * [16bit Unicode],[16bit Bytes], ...
   * @param numChars
   */
  qrcode.createStringToBytes = function(unicodeData, numChars) {

    // create conversion map.

    var unicodeMap = function() {

      var bin = base64DecodeInputStream(unicodeData);
      var read = function() {
        var b = bin.read();
        if (b == -1) throw 'eof';
        return b;
      };

      var count = 0;
      var unicodeMap = {};
      while (true) {
        var b0 = bin.read();
        if (b0 == -1) break;
        var b1 = read();
        var b2 = read();
        var b3 = read();
        var k = String.fromCharCode( (b0 << 8) | b1);
        var v = (b2 << 8) | b3;
        unicodeMap[k] = v;
        count += 1;
      }
      if (count != numChars) {
        throw count + ' != ' + numChars;
      }

      return unicodeMap;
    }();

    var unknownChar = '?'.charCodeAt(0);

    return function(s) {
      var bytes = [];
      for (var i = 0; i < s.length; i += 1) {
        var c = s.charCodeAt(i);
        if (c < 128) {
          bytes.push(c);
        } else {
          var b = unicodeMap[s.charAt(i)];
          if (typeof b == 'number') {
            if ( (b & 0xff) == b) {
              // 1byte
              bytes.push(b);
            } else {
              // 2bytes
              bytes.push(b >>> 8);
              bytes.push(b & 0xff);
            }
          } else {
            bytes.push(unknownChar);
          }
        }
      }
      return bytes;
    };
  };

  //---------------------------------------------------------------------
  // QRMode
  //---------------------------------------------------------------------

  var QRMode = {
    MODE_NUMBER :    1 << 0,
    MODE_ALPHA_NUM : 1 << 1,
    MODE_8BIT_BYTE : 1 << 2,
    MODE_KANJI :     1 << 3
  };

  //---------------------------------------------------------------------
  // QRErrorCorrectionLevel
  //---------------------------------------------------------------------

  var QRErrorCorrectionLevel = {
    L : 1,
    M : 0,
    Q : 3,
    H : 2
  };

  //---------------------------------------------------------------------
  // QRMaskPattern
  //---------------------------------------------------------------------

  var QRMaskPattern = {
    PATTERN000 : 0,
    PATTERN001 : 1,
    PATTERN010 : 2,
    PATTERN011 : 3,
    PATTERN100 : 4,
    PATTERN101 : 5,
    PATTERN110 : 6,
    PATTERN111 : 7
  };

  //---------------------------------------------------------------------
  // QRUtil
  //---------------------------------------------------------------------

  var QRUtil = function() {

    var PATTERN_POSITION_TABLE = [
      [],
      [6, 18],
      [6, 22],
      [6, 26],
      [6, 30],
      [6, 34],
      [6, 22, 38],
      [6, 24, 42],
      [6, 26, 46],
      [6, 28, 50],
      [6, 30, 54],
      [6, 32, 58],
      [6, 34, 62],
      [6, 26, 46, 66],
      [6, 26, 48, 70],
      [6, 26, 50, 74],
      [6, 30, 54, 78],
      [6, 30, 56, 82],
      [6, 30, 58, 86],
      [6, 34, 62, 90],
      [6, 28, 50, 72, 94],
      [6, 26, 50, 74, 98],
      [6, 30, 54, 78, 102],
      [6, 28, 54, 80, 106],
      [6, 32, 58, 84, 110],
      [6, 30, 58, 86, 114],
      [6, 34, 62, 90, 118],
      [6, 26, 50, 74, 98, 122],
      [6, 30, 54, 78, 102, 126],
      [6, 26, 52, 78, 104, 130],
      [6, 30, 56, 82, 108, 134],
      [6, 34, 60, 86, 112, 138],
      [6, 30, 58, 86, 114, 142],
      [6, 34, 62, 90, 118, 146],
      [6, 30, 54, 78, 102, 126, 150],
      [6, 24, 50, 76, 102, 128, 154],
      [6, 28, 54, 80, 106, 132, 158],
      [6, 32, 58, 84, 110, 136, 162],
      [6, 26, 54, 82, 110, 138, 166],
      [6, 30, 58, 86, 114, 142, 170]
    ];
    var G15 = (1 << 10) | (1 << 8) | (1 << 5) | (1 << 4) | (1 << 2) | (1 << 1) | (1 << 0);
    var G18 = (1 << 12) | (1 << 11) | (1 << 10) | (1 << 9) | (1 << 8) | (1 << 5) | (1 << 2) | (1 << 0);
    var G15_MASK = (1 << 14) | (1 << 12) | (1 << 10) | (1 << 4) | (1 << 1);

    var _this = {};

    var getBCHDigit = function(data) {
      var digit = 0;
      while (data != 0) {
        digit += 1;
        data >>>= 1;
      }
      return digit;
    };

    _this.getBCHTypeInfo = function(data) {
      var d = data << 10;
      while (getBCHDigit(d) - getBCHDigit(G15) >= 0) {
        d ^= (G15 << (getBCHDigit(d) - getBCHDigit(G15) ) );
      }
      return ( (data << 10) | d) ^ G15_MASK;
    };

    _this.getBCHTypeNumber = function(data) {
      var d = data << 12;
      while (getBCHDigit(d) - getBCHDigit(G18) >= 0) {
        d ^= (G18 << (getBCHDigit(d) - getBCHDigit(G18) ) );
      }
      return (data << 12) | d;
    };

    _this.getPatternPosition = function(typeNumber) {
      return PATTERN_POSITION_TABLE[typeNumber - 1];
    };

    _this.getMaskFunction = function(maskPattern) {

      switch (maskPattern) {

      case QRMaskPattern.PATTERN000 :
        return function(i, j) { return (i + j) % 2 == 0; };
      case QRMaskPattern.PATTERN001 :
        return function(i, j) { return i % 2 == 0; };
      case QRMaskPattern.PATTERN010 :
        return function(i, j) { return j % 3 == 0; };
      case QRMaskPattern.PATTERN011 :
        return function(i, j) { return (i + j) % 3 == 0; };
      case QRMaskPattern.PATTERN100 :
        return function(i, j) { return (Math.floor(i / 2) + Math.floor(j / 3) ) % 2 == 0; };
      case QRMaskPattern.PATTERN101 :
        return function(i, j) { return (i * j) % 2 + (i * j) % 3 == 0; };
      case QRMaskPattern.PATTERN110 :
        return function(i, j) { return ( (i * j) % 2 + (i * j) % 3) % 2 == 0; };
      case QRMaskPattern.PATTERN111 :
        return function(i, j) { return ( (i * j) % 3 + (i + j) % 2) % 2 == 0; };

      default :
        throw 'bad maskPattern:' + maskPattern;
      }
    };

    _this.getErrorCorrectPolynomial = function(errorCorrectLength) {
      var a = qrPolynomial([1], 0);
      for (var i = 0; i < errorCorrectLength; i += 1) {
        a = a.multiply(qrPolynomial([1, QRMath.gexp(i)], 0) );
      }
      return a;
    };

    _this.getLengthInBits = function(mode, type) {

      if (1 <= type && type < 10) {

        // 1 - 9

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 10;
        case QRMode.MODE_ALPHA_NUM : return 9;
        case QRMode.MODE_8BIT_BYTE : return 8;
        case QRMode.MODE_KANJI     : return 8;
        default :
          throw 'mode:' + mode;
        }

      } else if (type < 27) {

        // 10 - 26

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 12;
        case QRMode.MODE_ALPHA_NUM : return 11;
        case QRMode.MODE_8BIT_BYTE : return 16;
        case QRMode.MODE_KANJI     : return 10;
        default :
          throw 'mode:' + mode;
        }

      } else if (type < 41) {

        // 27 - 40

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 14;
        case QRMode.MODE_ALPHA_NUM : return 13;
        case QRMode.MODE_8BIT_BYTE : return 16;
        case QRMode.MODE_KANJI     : return 12;
        default :
          throw 'mode:' + mode;
        }

      } else {
        throw 'type:' + type;
      }
    };

    _this.getLostPoint = function(qrcode) {

      var moduleCount = qrcode.getModuleCount();

      var lostPoint = 0;

      // LEVEL1

      for (var row = 0; row < moduleCount; row += 1) {
        for (var col = 0; col < moduleCount; col += 1) {

          var sameCount = 0;
          var dark = qrcode.isDark(row, col);

          for (var r = -1; r <= 1; r += 1) {

            if (row + r < 0 || moduleCount <= row + r) {
              continue;
            }

            for (var c = -1; c <= 1; c += 1) {

              if (col + c < 0 || moduleCount <= col + c) {
                continue;
              }

              if (r == 0 && c == 0) {
                continue;
              }

              if (dark == qrcode.isDark(row + r, col + c) ) {
                sameCount += 1;
              }
            }
          }

          if (sameCount > 5) {
            lostPoint += (3 + sameCount - 5);
          }
        }
      };

      // LEVEL2

      for (var row = 0; row < moduleCount - 1; row += 1) {
        for (var col = 0; col < moduleCount - 1; col += 1) {
          var count = 0;
          if (qrcode.isDark(row, col) ) count += 1;
          if (qrcode.isDark(row + 1, col) ) count += 1;
          if (qrcode.isDark(row, col + 1) ) count += 1;
          if (qrcode.isDark(row + 1, col + 1) ) count += 1;
          if (count == 0 || count == 4) {
            lostPoint += 3;
          }
        }
      }

      // LEVEL3

      for (var row = 0; row < moduleCount; row += 1) {
        for (var col = 0; col < moduleCount - 6; col += 1) {
          if (qrcode.isDark(row, col)
              && !qrcode.isDark(row, col + 1)
              &&  qrcode.isDark(row, col + 2)
              &&  qrcode.isDark(row, col + 3)
              &&  qrcode.isDark(row, col + 4)
              && !qrcode.isDark(row, col + 5)
              &&  qrcode.isDark(row, col + 6) ) {
            lostPoint += 40;
          }
        }
      }

      for (var col = 0; col < moduleCount; col += 1) {
        for (var row = 0; row < moduleCount - 6; row += 1) {
          if (qrcode.isDark(row, col)
              && !qrcode.isDark(row + 1, col)
              &&  qrcode.isDark(row + 2, col)
              &&  qrcode.isDark(row + 3, col)
              &&  qrcode.isDark(row + 4, col)
              && !qrcode.isDark(row + 5, col)
              &&  qrcode.isDark(row + 6, col) ) {
            lostPoint += 40;
          }
        }
      }

      // LEVEL4

      var darkCount = 0;

      for (var col = 0; col < moduleCount; col += 1) {
        for (var row = 0; row < moduleCount; row += 1) {
          if (qrcode.isDark(row, col) ) {
            darkCount += 1;
          }
        }
      }

      var ratio = Math.abs(100 * darkCount / moduleCount / moduleCount - 50) / 5;
      lostPoint += ratio * 10;

      return lostPoint;
    };

    return _this;
  }();

  //---------------------------------------------------------------------
  // QRMath
  //---------------------------------------------------------------------

  var QRMath = function() {

    var EXP_TABLE = new Array(256);
    var LOG_TABLE = new Array(256);

    // initialize tables
    for (var i = 0; i < 8; i += 1) {
      EXP_TABLE[i] = 1 << i;
    }
    for (var i = 8; i < 256; i += 1) {
      EXP_TABLE[i] = EXP_TABLE[i - 4]
        ^ EXP_TABLE[i - 5]
        ^ EXP_TABLE[i - 6]
        ^ EXP_TABLE[i - 8];
    }
    for (var i = 0; i < 255; i += 1) {
      LOG_TABLE[EXP_TABLE[i] ] = i;
    }

    var _this = {};

    _this.glog = function(n) {

      if (n < 1) {
        throw 'glog(' + n + ')';
      }

      return LOG_TABLE[n];
    };

    _this.gexp = function(n) {

      while (n < 0) {
        n += 255;
      }

      while (n >= 256) {
        n -= 255;
      }

      return EXP_TABLE[n];
    };

    return _this;
  }();

  //---------------------------------------------------------------------
  // qrPolynomial
  //---------------------------------------------------------------------

  function qrPolynomial(num, shift) {

    if (typeof num.length == 'undefined') {
      throw num.length + '/' + shift;
    }

    var _num = function() {
      var offset = 0;
      while (offset < num.length && num[offset] == 0) {
        offset += 1;
      }
      var _num = new Array(num.length - offset + shift);
      for (var i = 0; i < num.length - offset; i += 1) {
        _num[i] = num[i + offset];
      }
      return _num;
    }();

    var _this = {};

    _this.getAt = function(index) {
      return _num[index];
    };

    _this.getLength = function() {
      return _num.length;
    };

    _this.multiply = function(e) {

      var num = new Array(_this.getLength() + e.getLength() - 1);

      for (var i = 0; i < _this.getLength(); i += 1) {
        for (var j = 0; j < e.getLength(); j += 1) {
          num[i + j] ^= QRMath.gexp(QRMath.glog(_this.getAt(i) ) + QRMath.glog(e.getAt(j) ) );
        }
      }

      return qrPolynomial(num, 0);
    };

    _this.mod = function(e) {

      if (_this.getLength() - e.getLength() < 0) {
        return _this;
      }

      var ratio = QRMath.glog(_this.getAt(0) ) - QRMath.glog(e.getAt(0) );

      var num = new Array(_this.getLength() );
      for (var i = 0; i < _this.getLength(); i += 1) {
        num[i] = _this.getAt(i);
      }

      for (var i = 0; i < e.getLength(); i += 1) {
        num[i] ^= QRMath.gexp(QRMath.glog(e.getAt(i) ) + ratio);
      }

      // recursive call
      return qrPolynomial(num, 0).mod(e);
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // QRRSBlock
  //---------------------------------------------------------------------

  var QRRSBlock = function() {

    var RS_BLOCK_TABLE = [

      // L
      // M
      // Q
      // H

      // 1
      [1, 26, 19],
      [1, 26, 16],
      [1, 26, 13],
      [1, 26, 9],

      // 2
      [1, 44, 34],
      [1, 44, 28],
      [1, 44, 22],
      [1, 44, 16],

      // 3
      [1, 70, 55],
      [1, 70, 44],
      [2, 35, 17],
      [2, 35, 13],

      // 4
      [1, 100, 80],
      [2, 50, 32],
      [2, 50, 24],
      [4, 25, 9],

      // 5
      [1, 134, 108],
      [2, 67, 43],
      [2, 33, 15, 2, 34, 16],
      [2, 33, 11, 2, 34, 12],

      // 6
      [2, 86, 68],
      [4, 43, 27],
      [4, 43, 19],
      [4, 43, 15],

      // 7
      [2, 98, 78],
      [4, 49, 31],
      [2, 32, 14, 4, 33, 15],
      [4, 39, 13, 1, 40, 14],

      // 8
      [2, 121, 97],
      [2, 60, 38, 2, 61, 39],
      [4, 40, 18, 2, 41, 19],
      [4, 40, 14, 2, 41, 15],

      // 9
      [2, 146, 116],
      [3, 58, 36, 2, 59, 37],
      [4, 36, 16, 4, 37, 17],
      [4, 36, 12, 4, 37, 13],

      // 10
      [2, 86, 68, 2, 87, 69],
      [4, 69, 43, 1, 70, 44],
      [6, 43, 19, 2, 44, 20],
      [6, 43, 15, 2, 44, 16],

      // 11
      [4, 101, 81],
      [1, 80, 50, 4, 81, 51],
      [4, 50, 22, 4, 51, 23],
      [3, 36, 12, 8, 37, 13],

      // 12
      [2, 116, 92, 2, 117, 93],
      [6, 58, 36, 2, 59, 37],
      [4, 46, 20, 6, 47, 21],
      [7, 42, 14, 4, 43, 15],

      // 13
      [4, 133, 107],
      [8, 59, 37, 1, 60, 38],
      [8, 44, 20, 4, 45, 21],
      [12, 33, 11, 4, 34, 12],

      // 14
      [3, 145, 115, 1, 146, 116],
      [4, 64, 40, 5, 65, 41],
      [11, 36, 16, 5, 37, 17],
      [11, 36, 12, 5, 37, 13],

      // 15
      [5, 109, 87, 1, 110, 88],
      [5, 65, 41, 5, 66, 42],
      [5, 54, 24, 7, 55, 25],
      [11, 36, 12, 7, 37, 13],

      // 16
      [5, 122, 98, 1, 123, 99],
      [7, 73, 45, 3, 74, 46],
      [15, 43, 19, 2, 44, 20],
      [3, 45, 15, 13, 46, 16],

      // 17
      [1, 135, 107, 5, 136, 108],
      [10, 74, 46, 1, 75, 47],
      [1, 50, 22, 15, 51, 23],
      [2, 42, 14, 17, 43, 15],

      // 18
      [5, 150, 120, 1, 151, 121],
      [9, 69, 43, 4, 70, 44],
      [17, 50, 22, 1, 51, 23],
      [2, 42, 14, 19, 43, 15],

      // 19
      [3, 141, 113, 4, 142, 114],
      [3, 70, 44, 11, 71, 45],
      [17, 47, 21, 4, 48, 22],
      [9, 39, 13, 16, 40, 14],

      // 20
      [3, 135, 107, 5, 136, 108],
      [3, 67, 41, 13, 68, 42],
      [15, 54, 24, 5, 55, 25],
      [15, 43, 15, 10, 44, 16],

      // 21
      [4, 144, 116, 4, 145, 117],
      [17, 68, 42],
      [17, 50, 22, 6, 51, 23],
      [19, 46, 16, 6, 47, 17],

      // 22
      [2, 139, 111, 7, 140, 112],
      [17, 74, 46],
      [7, 54, 24, 16, 55, 25],
      [34, 37, 13],

      // 23
      [4, 151, 121, 5, 152, 122],
      [4, 75, 47, 14, 76, 48],
      [11, 54, 24, 14, 55, 25],
      [16, 45, 15, 14, 46, 16],

      // 24
      [6, 147, 117, 4, 148, 118],
      [6, 73, 45, 14, 74, 46],
      [11, 54, 24, 16, 55, 25],
      [30, 46, 16, 2, 47, 17],

      // 25
      [8, 132, 106, 4, 133, 107],
      [8, 75, 47, 13, 76, 48],
      [7, 54, 24, 22, 55, 25],
      [22, 45, 15, 13, 46, 16],

      // 26
      [10, 142, 114, 2, 143, 115],
      [19, 74, 46, 4, 75, 47],
      [28, 50, 22, 6, 51, 23],
      [33, 46, 16, 4, 47, 17],

      // 27
      [8, 152, 122, 4, 153, 123],
      [22, 73, 45, 3, 74, 46],
      [8, 53, 23, 26, 54, 24],
      [12, 45, 15, 28, 46, 16],

      // 28
      [3, 147, 117, 10, 148, 118],
      [3, 73, 45, 23, 74, 46],
      [4, 54, 24, 31, 55, 25],
      [11, 45, 15, 31, 46, 16],

      // 29
      [7, 146, 116, 7, 147, 117],
      [21, 73, 45, 7, 74, 46],
      [1, 53, 23, 37, 54, 24],
      [19, 45, 15, 26, 46, 16],

      // 30
      [5, 145, 115, 10, 146, 116],
      [19, 75, 47, 10, 76, 48],
      [15, 54, 24, 25, 55, 25],
      [23, 45, 15, 25, 46, 16],

      // 31
      [13, 145, 115, 3, 146, 116],
      [2, 74, 46, 29, 75, 47],
      [42, 54, 24, 1, 55, 25],
      [23, 45, 15, 28, 46, 16],

      // 32
      [17, 145, 115],
      [10, 74, 46, 23, 75, 47],
      [10, 54, 24, 35, 55, 25],
      [19, 45, 15, 35, 46, 16],

      // 33
      [17, 145, 115, 1, 146, 116],
      [14, 74, 46, 21, 75, 47],
      [29, 54, 24, 19, 55, 25],
      [11, 45, 15, 46, 46, 16],

      // 34
      [13, 145, 115, 6, 146, 116],
      [14, 74, 46, 23, 75, 47],
      [44, 54, 24, 7, 55, 25],
      [59, 46, 16, 1, 47, 17],

      // 35
      [12, 151, 121, 7, 152, 122],
      [12, 75, 47, 26, 76, 48],
      [39, 54, 24, 14, 55, 25],
      [22, 45, 15, 41, 46, 16],

      // 36
      [6, 151, 121, 14, 152, 122],
      [6, 75, 47, 34, 76, 48],
      [46, 54, 24, 10, 55, 25],
      [2, 45, 15, 64, 46, 16],

      // 37
      [17, 152, 122, 4, 153, 123],
      [29, 74, 46, 14, 75, 47],
      [49, 54, 24, 10, 55, 25],
      [24, 45, 15, 46, 46, 16],

      // 38
      [4, 152, 122, 18, 153, 123],
      [13, 74, 46, 32, 75, 47],
      [48, 54, 24, 14, 55, 25],
      [42, 45, 15, 32, 46, 16],

      // 39
      [20, 147, 117, 4, 148, 118],
      [40, 75, 47, 7, 76, 48],
      [43, 54, 24, 22, 55, 25],
      [10, 45, 15, 67, 46, 16],

      // 40
      [19, 148, 118, 6, 149, 119],
      [18, 75, 47, 31, 76, 48],
      [34, 54, 24, 34, 55, 25],
      [20, 45, 15, 61, 46, 16]
    ];

    var qrRSBlock = function(totalCount, dataCount) {
      var _this = {};
      _this.totalCount = totalCount;
      _this.dataCount = dataCount;
      return _this;
    };

    var _this = {};

    var getRsBlockTable = function(typeNumber, errorCorrectionLevel) {

      switch(errorCorrectionLevel) {
      case QRErrorCorrectionLevel.L :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 0];
      case QRErrorCorrectionLevel.M :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 1];
      case QRErrorCorrectionLevel.Q :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 2];
      case QRErrorCorrectionLevel.H :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 3];
      default :
        return undefined;
      }
    };

    _this.getRSBlocks = function(typeNumber, errorCorrectionLevel) {

      var rsBlock = getRsBlockTable(typeNumber, errorCorrectionLevel);

      if (typeof rsBlock == 'undefined') {
        throw 'bad rs block @ typeNumber:' + typeNumber +
            '/errorCorrectionLevel:' + errorCorrectionLevel;
      }

      var length = rsBlock.length / 3;

      var list = [];

      for (var i = 0; i < length; i += 1) {

        var count = rsBlock[i * 3 + 0];
        var totalCount = rsBlock[i * 3 + 1];
        var dataCount = rsBlock[i * 3 + 2];

        for (var j = 0; j < count; j += 1) {
          list.push(qrRSBlock(totalCount, dataCount) );
        }
      }

      return list;
    };

    return _this;
  }();

  //---------------------------------------------------------------------
  // qrBitBuffer
  //---------------------------------------------------------------------

  var qrBitBuffer = function() {

    var _buffer = [];
    var _length = 0;

    var _this = {};

    _this.getBuffer = function() {
      return _buffer;
    };

    _this.getAt = function(index) {
      var bufIndex = Math.floor(index / 8);
      return ( (_buffer[bufIndex] >>> (7 - index % 8) ) & 1) == 1;
    };

    _this.put = function(num, length) {
      for (var i = 0; i < length; i += 1) {
        _this.putBit( ( (num >>> (length - i - 1) ) & 1) == 1);
      }
    };

    _this.getLengthInBits = function() {
      return _length;
    };

    _this.putBit = function(bit) {

      var bufIndex = Math.floor(_length / 8);
      if (_buffer.length <= bufIndex) {
        _buffer.push(0);
      }

      if (bit) {
        _buffer[bufIndex] |= (0x80 >>> (_length % 8) );
      }

      _length += 1;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qrNumber
  //---------------------------------------------------------------------

  var qrNumber = function(data) {

    var _mode = QRMode.MODE_NUMBER;
    var _data = data;

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return _data.length;
    };

    _this.write = function(buffer) {

      var data = _data;

      var i = 0;

      while (i + 2 < data.length) {
        buffer.put(strToNum(data.substring(i, i + 3) ), 10);
        i += 3;
      }

      if (i < data.length) {
        if (data.length - i == 1) {
          buffer.put(strToNum(data.substring(i, i + 1) ), 4);
        } else if (data.length - i == 2) {
          buffer.put(strToNum(data.substring(i, i + 2) ), 7);
        }
      }
    };

    var strToNum = function(s) {
      var num = 0;
      for (var i = 0; i < s.length; i += 1) {
        num = num * 10 + chatToNum(s.charAt(i) );
      }
      return num;
    };

    var chatToNum = function(c) {
      if ('0' <= c && c <= '9') {
        return c.charCodeAt(0) - '0'.charCodeAt(0);
      }
      throw 'illegal char :' + c;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qrAlphaNum
  //---------------------------------------------------------------------

  var qrAlphaNum = function(data) {

    var _mode = QRMode.MODE_ALPHA_NUM;
    var _data = data;

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return _data.length;
    };

    _this.write = function(buffer) {

      var s = _data;

      var i = 0;

      while (i + 1 < s.length) {
        buffer.put(
          getCode(s.charAt(i) ) * 45 +
          getCode(s.charAt(i + 1) ), 11);
        i += 2;
      }

      if (i < s.length) {
        buffer.put(getCode(s.charAt(i) ), 6);
      }
    };

    var getCode = function(c) {

      if ('0' <= c && c <= '9') {
        return c.charCodeAt(0) - '0'.charCodeAt(0);
      } else if ('A' <= c && c <= 'Z') {
        return c.charCodeAt(0) - 'A'.charCodeAt(0) + 10;
      } else {
        switch (c) {
        case ' ' : return 36;
        case '$' : return 37;
        case '%' : return 38;
        case '*' : return 39;
        case '+' : return 40;
        case '-' : return 41;
        case '.' : return 42;
        case '/' : return 43;
        case ':' : return 44;
        default :
          throw 'illegal char :' + c;
        }
      }
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qr8BitByte
  //---------------------------------------------------------------------

  var qr8BitByte = function(data) {

    var _mode = QRMode.MODE_8BIT_BYTE;
    var _data = data;
    var _bytes = qrcode.stringToBytes(data);

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return _bytes.length;
    };

    _this.write = function(buffer) {
      for (var i = 0; i < _bytes.length; i += 1) {
        buffer.put(_bytes[i], 8);
      }
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qrKanji
  //---------------------------------------------------------------------

  var qrKanji = function(data) {

    var _mode = QRMode.MODE_KANJI;
    var _data = data;

    var stringToBytes = qrcode.stringToBytesFuncs['SJIS'];
    if (!stringToBytes) {
      throw 'sjis not supported.';
    }
    !function(c, code) {
      // self test for sjis support.
      var test = stringToBytes(c);
      if (test.length != 2 || ( (test[0] << 8) | test[1]) != code) {
        throw 'sjis not supported.';
      }
    }('\u53cb', 0x9746);

    var _bytes = stringToBytes(data);

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return ~~(_bytes.length / 2);
    };

    _this.write = function(buffer) {

      var data = _bytes;

      var i = 0;

      while (i + 1 < data.length) {

        var c = ( (0xff & data[i]) << 8) | (0xff & data[i + 1]);

        if (0x8140 <= c && c <= 0x9FFC) {
          c -= 0x8140;
        } else if (0xE040 <= c && c <= 0xEBBF) {
          c -= 0xC140;
        } else {
          throw 'illegal char at ' + (i + 1) + '/' + c;
        }

        c = ( (c >>> 8) & 0xff) * 0xC0 + (c & 0xff);

        buffer.put(c, 13);

        i += 2;
      }

      if (i < data.length) {
        throw 'illegal char at ' + (i + 1);
      }
    };

    return _this;
  };

  //=====================================================================
  // GIF Support etc.
  //

  //---------------------------------------------------------------------
  // byteArrayOutputStream
  //---------------------------------------------------------------------

  var byteArrayOutputStream = function() {

    var _bytes = [];

    var _this = {};

    _this.writeByte = function(b) {
      _bytes.push(b & 0xff);
    };

    _this.writeShort = function(i) {
      _this.writeByte(i);
      _this.writeByte(i >>> 8);
    };

    _this.writeBytes = function(b, off, len) {
      off = off || 0;
      len = len || b.length;
      for (var i = 0; i < len; i += 1) {
        _this.writeByte(b[i + off]);
      }
    };

    _this.writeString = function(s) {
      for (var i = 0; i < s.length; i += 1) {
        _this.writeByte(s.charCodeAt(i) );
      }
    };

    _this.toByteArray = function() {
      return _bytes;
    };

    _this.toString = function() {
      var s = '';
      s += '[';
      for (var i = 0; i < _bytes.length; i += 1) {
        if (i > 0) {
          s += ',';
        }
        s += _bytes[i];
      }
      s += ']';
      return s;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // base64EncodeOutputStream
  //---------------------------------------------------------------------

  var base64EncodeOutputStream = function() {

    var _buffer = 0;
    var _buflen = 0;
    var _length = 0;
    var _base64 = '';

    var _this = {};

    var writeEncoded = function(b) {
      _base64 += String.fromCharCode(encode(b & 0x3f) );
    };

    var encode = function(n) {
      if (n < 0) {
        // error.
      } else if (n < 26) {
        return 0x41 + n;
      } else if (n < 52) {
        return 0x61 + (n - 26);
      } else if (n < 62) {
        return 0x30 + (n - 52);
      } else if (n == 62) {
        return 0x2b;
      } else if (n == 63) {
        return 0x2f;
      }
      throw 'n:' + n;
    };

    _this.writeByte = function(n) {

      _buffer = (_buffer << 8) | (n & 0xff);
      _buflen += 8;
      _length += 1;

      while (_buflen >= 6) {
        writeEncoded(_buffer >>> (_buflen - 6) );
        _buflen -= 6;
      }
    };

    _this.flush = function() {

      if (_buflen > 0) {
        writeEncoded(_buffer << (6 - _buflen) );
        _buffer = 0;
        _buflen = 0;
      }

      if (_length % 3 != 0) {
        // padding
        var padlen = 3 - _length % 3;
        for (var i = 0; i < padlen; i += 1) {
          _base64 += '=';
        }
      }
    };

    _this.toString = function() {
      return _base64;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // base64DecodeInputStream
  //---------------------------------------------------------------------

  var base64DecodeInputStream = function(str) {

    var _str = str;
    var _pos = 0;
    var _buffer = 0;
    var _buflen = 0;

    var _this = {};

    _this.read = function() {

      while (_buflen < 8) {

        if (_pos >= _str.length) {
          if (_buflen == 0) {
            return -1;
          }
          throw 'unexpected end of file./' + _buflen;
        }

        var c = _str.charAt(_pos);
        _pos += 1;

        if (c == '=') {
          _buflen = 0;
          return -1;
        } else if (c.match(/^\s$/) ) {
          // ignore if whitespace.
          continue;
        }

        _buffer = (_buffer << 6) | decode(c.charCodeAt(0) );
        _buflen += 6;
      }

      var n = (_buffer >>> (_buflen - 8) ) & 0xff;
      _buflen -= 8;
      return n;
    };

    var decode = function(c) {
      if (0x41 <= c && c <= 0x5a) {
        return c - 0x41;
      } else if (0x61 <= c && c <= 0x7a) {
        return c - 0x61 + 26;
      } else if (0x30 <= c && c <= 0x39) {
        return c - 0x30 + 52;
      } else if (c == 0x2b) {
        return 62;
      } else if (c == 0x2f) {
        return 63;
      } else {
        throw 'c:' + c;
      }
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // gifImage (B/W)
  //---------------------------------------------------------------------

  var gifImage = function(width, height) {

    var _width = width;
    var _height = height;
    var _data = new Array(width * height);

    var _this = {};

    _this.setPixel = function(x, y, pixel) {
      _data[y * _width + x] = pixel;
    };

    _this.write = function(out) {

      //---------------------------------
      // GIF Signature

      out.writeString('GIF87a');

      //---------------------------------
      // Screen Descriptor

      out.writeShort(_width);
      out.writeShort(_height);

      out.writeByte(0x80); // 2bit
      out.writeByte(0);
      out.writeByte(0);

      //---------------------------------
      // Global Color Map

      // black
      out.writeByte(0x00);
      out.writeByte(0x00);
      out.writeByte(0x00);

      // white
      out.writeByte(0xff);
      out.writeByte(0xff);
      out.writeByte(0xff);

      //---------------------------------
      // Image Descriptor

      out.writeString(',');
      out.writeShort(0);
      out.writeShort(0);
      out.writeShort(_width);
      out.writeShort(_height);
      out.writeByte(0);

      //---------------------------------
      // Local Color Map

      //---------------------------------
      // Raster Data

      var lzwMinCodeSize = 2;
      var raster = getLZWRaster(lzwMinCodeSize);

      out.writeByte(lzwMinCodeSize);

      var offset = 0;

      while (raster.length - offset > 255) {
        out.writeByte(255);
        out.writeBytes(raster, offset, 255);
        offset += 255;
      }

      out.writeByte(raster.length - offset);
      out.writeBytes(raster, offset, raster.length - offset);
      out.writeByte(0x00);

      //---------------------------------
      // GIF Terminator
      out.writeString(';');
    };

    var bitOutputStream = function(out) {

      var _out = out;
      var _bitLength = 0;
      var _bitBuffer = 0;

      var _this = {};

      _this.write = function(data, length) {

        if ( (data >>> length) != 0) {
          throw 'length over';
        }

        while (_bitLength + length >= 8) {
          _out.writeByte(0xff & ( (data << _bitLength) | _bitBuffer) );
          length -= (8 - _bitLength);
          data >>>= (8 - _bitLength);
          _bitBuffer = 0;
          _bitLength = 0;
        }

        _bitBuffer = (data << _bitLength) | _bitBuffer;
        _bitLength = _bitLength + length;
      };

      _this.flush = function() {
        if (_bitLength > 0) {
          _out.writeByte(_bitBuffer);
        }
      };

      return _this;
    };

    var getLZWRaster = function(lzwMinCodeSize) {

      var clearCode = 1 << lzwMinCodeSize;
      var endCode = (1 << lzwMinCodeSize) + 1;
      var bitLength = lzwMinCodeSize + 1;

      // Setup LZWTable
      var table = lzwTable();

      for (var i = 0; i < clearCode; i += 1) {
        table.add(String.fromCharCode(i) );
      }
      table.add(String.fromCharCode(clearCode) );
      table.add(String.fromCharCode(endCode) );

      var byteOut = byteArrayOutputStream();
      var bitOut = bitOutputStream(byteOut);

      // clear code
      bitOut.write(clearCode, bitLength);

      var dataIndex = 0;

      var s = String.fromCharCode(_data[dataIndex]);
      dataIndex += 1;

      while (dataIndex < _data.length) {

        var c = String.fromCharCode(_data[dataIndex]);
        dataIndex += 1;

        if (table.contains(s + c) ) {

          s = s + c;

        } else {

          bitOut.write(table.indexOf(s), bitLength);

          if (table.size() < 0xfff) {

            if (table.size() == (1 << bitLength) ) {
              bitLength += 1;
            }

            table.add(s + c);
          }

          s = c;
        }
      }

      bitOut.write(table.indexOf(s), bitLength);

      // end code
      bitOut.write(endCode, bitLength);

      bitOut.flush();

      return byteOut.toByteArray();
    };

    var lzwTable = function() {

      var _map = {};
      var _size = 0;

      var _this = {};

      _this.add = function(key) {
        if (_this.contains(key) ) {
          throw 'dup key:' + key;
        }
        _map[key] = _size;
        _size += 1;
      };

      _this.size = function() {
        return _size;
      };

      _this.indexOf = function(key) {
        return _map[key];
      };

      _this.contains = function(key) {
        return typeof _map[key] != 'undefined';
      };

      return _this;
    };

    return _this;
  };

  var createDataURL = function(width, height, getPixel) {
    var gif = gifImage(width, height);
    for (var y = 0; y < height; y += 1) {
      for (var x = 0; x < width; x += 1) {
        gif.setPixel(x, y, getPixel(x, y) );
      }
    }

    var b = byteArrayOutputStream();
    gif.write(b);

    var base64 = base64EncodeOutputStream();
    var bytes = b.toByteArray();
    for (var i = 0; i < bytes.length; i += 1) {
      base64.writeByte(bytes[i]);
    }
    base64.flush();

    return 'data:image/gif;base64,' + base64;
  };

  //---------------------------------------------------------------------
  // returns qrcode function.

  return qrcode;
}();

// multibyte support
!function() {

  qrcode.stringToBytesFuncs['UTF-8'] = function(s) {
    // http://stackoverflow.com/questions/18729405/how-to-convert-utf8-string-to-byte-array
    function toUTF8Array(str) {
      var utf8 = [];
      for (var i=0; i < str.length; i++) {
        var charcode = str.charCodeAt(i);
        if (charcode < 0x80) utf8.push(charcode);
        else if (charcode < 0x800) {
          utf8.push(0xc0 | (charcode >> 6),
              0x80 | (charcode & 0x3f));
        }
        else if (charcode < 0xd800 || charcode >= 0xe000) {
          utf8.push(0xe0 | (charcode >> 12),
              0x80 | ((charcode>>6) & 0x3f),
              0x80 | (charcode & 0x3f));
        }
        // surrogate pair
        else {
          i++;
          // UTF-16 encodes 0x10000-0x10FFFF by
          // subtracting 0x10000 and splitting the
          // 20 bits of 0x0-0xFFFFF into two halves
          charcode = 0x10000 + (((charcode & 0x3ff)<<10)
            | (str.charCodeAt(i) & 0x3ff));
          utf8.push(0xf0 | (charcode >>18),
              0x80 | ((charcode>>12) & 0x3f),
              0x80 | ((charcode>>6) & 0x3f),
              0x80 | (charcode & 0x3f));
        }
      }
      return utf8;
    }
    return toUTF8Array(s);
  };

}();

(function (factory) {
  if (typeof define === 'function' && define.amd) {
      define([], factory);
  } else if (typeof exports === 'object') {
      module.exports = factory();
  }
}(function () {
    return qrcode;
}));

    </script>
    <script>
    (function () {
        var MIN = <?php echo (int)MIN_PASSWORD_LENGTH; ?>;
        var $ = function (id) { return document.getElementById(id); };
        var dev = $('devId'), spinner = $('spinner'), lookupMsg = $('lookupMsg'), profile = $('profile'),
            idEmail = $('lookupEmail'), emailMsg = $('emailMsg'), roleLine = $('roleLine'), roleBadge = $('roleBadge'), devWrap = $('devWrap'),
            pwBox = $('pwBox'), pw1 = $('pw1'), pw2 = $('pw2'), btn = $('submitBtn'),
            meter = $('meter'), meterLabel = $('meterLabel'), matchMsg = $('matchMsg');
        var OTPLEN = <?php echo (int)OTP_LENGTH; ?>;
        var otpBox = $('otpBox'), sendBtn = $('sendOtpBtn'), otpEntry = $('otpEntry'), otpCode = $('otpCode'),
            verifyBtn = $('verifyOtpBtn'), otpMsg = $('otpMsg'), otpNote = $('otpNote');
        var found = false, verified = false, timer = null, seq = 0, lastDev = '', cd = null;
        var keepEmail = <?php echo json_encode($emailValue, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT); ?>;   // email typed before an error reload

        function emsg(text, kind) { emailMsg.textContent = text; emailMsg.className = 'hint' + (kind ? ' ' + kind : ''); }
        function showRole(role) {
            roleLine.hidden = !role;
            if (!role) { return; }
            roleBadge.textContent = role === 'admin' ? 'Admin' : 'Employee';
            roleBadge.className = 'badge ' + (role === 'admin' ? 'role-admin' : 'role-employee');
        }

        function msg(text, kind) { lookupMsg.textContent = text; lookupMsg.className = 'hint' + (kind ? ' ' + kind : ''); }

        function omsg(text, kind) { otpMsg.textContent = text; otpMsg.className = 'hint' + (kind ? ' ' + kind : ''); }

        // the password + email fields open only after the code is verified
        function setVerified(v) {
            verified = v;
            pwBox.classList.toggle('locked', !v);
            pw1.disabled = pw2.disabled = !v;
            if (!v) { pw1.value = ''; pw2.value = ''; }
            if (v) {
                clearInterval(cd);
                sendBtn.hidden = true; otpEntry.hidden = true;
                otpNote.textContent = 'Your email is verified.';
                omsg('Email verified. Now enter your new password.', 'ok');
            }
            check();
        }

        function resetOtpUI() {
            clearInterval(cd);
            sendBtn.hidden = false; sendBtn.disabled = false; sendBtn.textContent = 'Send Verification Code';
            otpEntry.hidden = true; otpCode.value = ''; verifyBtn.disabled = true;
            otpNote.textContent = 'To protect your account, we will send a ' + OTPLEN + '-digit code to your registered email address (the one saved in the system, not a new one typed above). The new email is saved only after verification.';
            omsg('');
        }

        function setFound(ok) {
            found = ok;
            profile.hidden = !ok;
            otpBox.hidden = !ok;
            $('pEmail').disabled = !ok;          // email is editable as soon as the user is found
            $('picBox').hidden = !ok;            // picture part (before the password) opens when the user is found
            $('pPicFile').disabled = !ok;
            if (!ok) { $('pPicFile').value = ''; $('camData').value = ''; showPic(''); currentPic = ''; }
            if (!ok) { resetOtpUI(); lastDev = ''; }
            setVerified(false);
        }

        function post(params) {
            var body = new URLSearchParams();
            Object.keys(params).forEach(function (k) { body.set(k, params[k]); });
            body.set('csrf', $('csrf').value);
            body.set('device_user_id', dev.value.trim());
            return fetch(location.pathname, { method: 'POST', body: body, credentials: 'same-origin' })
                .then(function (r) { return r.json(); });
        }

        function countdown(sec) {
            clearInterval(cd);
            sendBtn.disabled = true;
            var left = sec;
            function tick() {
                if (left <= 0) { clearInterval(cd); sendBtn.disabled = false; sendBtn.textContent = 'Resend Code'; return; }
                sendBtn.textContent = 'Resend code in ' + left + 's';
                left--;
            }
            tick();
            cd = setInterval(tick, 1000);
        }

        sendBtn.addEventListener('click', function () {
            sendBtn.disabled = true; sendBtn.textContent = 'Sending...'; omsg('');
            post({ action: 'send_otp' }).then(function (d) {
                if (d.ok) {
                    otpEntry.hidden = false; otpCode.value = ''; verifyBtn.disabled = true; otpCode.focus();
                    omsg(d.msg + ' It is valid for ' + d.mins + ' minutes.', 'ok');
                    countdown(d.wait || 60);
                } else {
                    omsg(d.msg || 'Could not send the code.', 'err');
                    if (d.wait) { countdown(d.wait); } else { sendBtn.disabled = false; sendBtn.textContent = 'Send Verification Code'; }
                }
            }).catch(function () {
                omsg('Could not send the code. Please try again.', 'err');
                sendBtn.disabled = false; sendBtn.textContent = 'Send Verification Code';
            });
        });

        otpCode.addEventListener('input', function () {
            otpCode.value = otpCode.value.replace(/\D/g, '').slice(0, OTPLEN);
            verifyBtn.disabled = otpCode.value.length !== OTPLEN;
        });
        otpCode.addEventListener('keydown', function (e) {
            if (e.key === 'Enter') { e.preventDefault(); if (!verifyBtn.disabled) { verifyBtn.click(); } }
        });

        verifyBtn.addEventListener('click', function () {
            verifyBtn.disabled = true; verifyBtn.textContent = 'Checking...';
            post({ action: 'verify_otp', code: otpCode.value }).then(function (d) {
                verifyBtn.textContent = 'Verify Code';
                if (d.ok) { setVerified(true); return; }
                omsg(d.msg || 'Wrong code.', 'err');
                otpCode.value = ''; otpCode.focus();
                if (d.expired) { otpEntry.hidden = true; clearInterval(cd); sendBtn.disabled = false; sendBtn.textContent = 'Send a New Code'; }
            }).catch(function () {
                verifyBtn.textContent = 'Verify Code'; verifyBtn.disabled = false;
                omsg('Could not check the code. Please try again.', 'err');
            });
        });

        var currentPic = '';
        function showPic(src) {
            var img = $('pPic'), empty = $('pPicEmpty');
            if (src) { img.src = src; img.hidden = false; empty.hidden = true; }
            else { img.removeAttribute('src'); img.hidden = true; empty.hidden = false; }
        }
        $('pPicFile').addEventListener('change', function () {
            var f = this.files && this.files[0];
            if (!f) { showPic($('camData').value || currentPic); return; }
            $('camData').value = '';                      // a chosen file replaces the camera photo
            if (f.size > 2 * 1024 * 1024) { alert('Picture is too big (maximum 2 MB).'); this.value = ''; showPic(currentPic); return; }
            showPic(URL.createObjectURL(f));
        });

        // ---- picture source dialog: Computer file / Laptop-USB camera / Mobile camera ----
        // all three end up in the same <input name="profile_picture">, so the saving code on the server is unchanged
        var picUi = $('picUi'), picModal = $('picModal'), camModal = $('camModal'), camVideo = $('camVideo'),
            camMsg = $('camMsg'), camSnap = $('camSnap'), mobileFile = $('pPicMobile'), camStream = null;
        document.body.appendChild(picUi);                 // outside the blurred card, so the dialog covers the whole screen

        function stopCam() {
            if (camStream) { camStream.getTracks().forEach(function (t) { t.stop(); }); camStream = null; }
            camVideo.srcObject = null;
        }
        function closePicDialogs() { picModal.hidden = true; camModal.hidden = true; qrRun++; qrModal.hidden = true; stopCam(); }

        // camera photo: shrink to max 1280 px JPEG, show it on the form and keep it in the hidden field
        // (works on every mobile browser; nothing has to be copied into the file input)
        function useCanvas(source, w, h) {
            var k = Math.min(1, 1280 / Math.max(w, h));
            var c = document.createElement('canvas');
            c.width = Math.round(w * k); c.height = Math.round(h * k);
            c.getContext('2d').drawImage(source, 0, 0, c.width, c.height);
            setCameraPicture(c.toDataURL('image/jpeg', 0.85));
        }
        // show the camera photo on the form and keep it for saving
        function setCameraPicture(data) {
            if (data.indexOf('data:image/jpeg') !== 0) { alert('Picture nahi ban saki. Dobara photo lein.'); return; }
            $('pPicFile').value = '';
            $('camData').value = data;
            showPic(data);
            $('picNote').textContent = 'Photo lag gayi. Save karne ke liye Update Password dabayein.';
            $('picBox').scrollIntoView({ block: 'center' });
        }

        // computer: QR code for the phone, then wait for the photo
        var qrModal = $('qrModal'), qrRun = 0;
        function qmsg(text) { $('qrMsg').textContent = text; }
        function drawQr(text) {
            var q = qrcode(0, 'M'); q.addData(text); q.make();
            $('qrBox').innerHTML = q.createImgTag(5, 8);
        }
        $('qrUrl').addEventListener('input', function () { if (this.value) { drawQr(this.value); } });
        function camCall(action) {
            var body = new URLSearchParams();
            body.set('action', action); body.set('csrf', $('csrf').value);
            return fetch(location.pathname, { method: 'POST', body: body, credentials: 'same-origin' })
                .then(function (r) { return r.json(); });
        }
        function waitPhoto(run) {
            setTimeout(function () {
                if (run !== qrRun) { return; }
                camCall('cam_poll').then(function (d) {
                    if (run !== qrRun) { return; }
                    if (d.picture) { closePicDialogs(); setCameraPicture(d.picture); return; }
                    if (!d.ok) { qmsg(d.msg); return; }
                    waitPhoto(run);
                }).catch(function () { waitPhoto(run); });
            }, 2000);
        }
        function openQr() {
            var run = ++qrRun;
            picModal.hidden = true; qrModal.hidden = false; $('qrBox').innerHTML = ''; $('qrUrl').value = ''; qmsg('QR code ban raha hai...');
            camCall('cam_start').then(function (d) {
                if (run !== qrRun) { return; }
                if (!d.ok) { qmsg(d.msg); return; }
                $('qrUrl').value = d.url; drawQr(d.url); qmsg('Photo ka intezar hai...');
                waitPhoto(run);
            }).catch(function () { qmsg('QR code nahi ban saka. Page reload karein.'); });
        }
        $('qrCancel').addEventListener('click', function () { closePicDialogs(); });

        $('picBtn').addEventListener('click', function () {
            if ($('pPicFile').disabled) { return; }       // opens only after the user is found
            picModal.hidden = false;
        });

        // 1) Computer se (file)
        $('optFile').addEventListener('click', function () { picModal.hidden = true; $('pPicFile').click(); });

        // 3) Mobile Camera se: the <label> opens the phone camera itself
        // on a computer there is no phone camera, so a QR code is shown instead
        $('optMobile').addEventListener('click', function (e) {
            if (!/Android|iPhone|iPad|iPod|Mobi/i.test(navigator.userAgent)) { e.preventDefault(); openQr(); return; }
            setTimeout(function () { picModal.hidden = true; }, 0);
        });
        mobileFile.addEventListener('change', function () {
            var f = mobileFile.files && mobileFile.files[0];
            if (!f) { return; }
            picModal.hidden = true;
            var url = URL.createObjectURL(f), img = new Image();
            img.onload = function () {
                useCanvas(img, img.naturalWidth, img.naturalHeight);
                URL.revokeObjectURL(url);
                mobileFile.value = '';                    // cleared only after the photo is read
            };
            img.onerror = function () {
                URL.revokeObjectURL(url);
                mobileFile.value = '';
                alert('Ye photo open nahi ho saki. Dobara photo lein.');
            };
            img.src = url;
        });

        // 2) Laptop / USB Camera se
        $('optWebcam').addEventListener('click', function () {
            picModal.hidden = true; camMsg.textContent = ''; camSnap.disabled = true; camModal.hidden = false;
            if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
                camMsg.textContent = 'Is browser mein camera nahi khul sakta. Site HTTPS ya localhost par honi chahiye.';
                return;
            }
            navigator.mediaDevices.getUserMedia({ video: { width: { ideal: 1280 }, height: { ideal: 720 } }, audio: false })
                .then(function (s) {
                    if (camModal.hidden) { s.getTracks().forEach(function (t) { t.stop(); }); return; }   // closed while waiting
                    camStream = s; camVideo.srcObject = s; camSnap.disabled = false;
                })
                .catch(function () {
                    camMsg.textContent = 'Camera nahi khul saka. Browser mein camera ki permission allow karein aur camera check karein.';
                });
        });
        camSnap.addEventListener('click', function () {
            if (!camStream || !camVideo.videoWidth) { return; }
            useCanvas(camVideo, camVideo.videoWidth, camVideo.videoHeight);
            closePicDialogs();
        });

        $('optCancel').addEventListener('click', closePicDialogs);
        $('camCancel').addEventListener('click', closePicDialogs);
        [picModal, camModal, $('qrModal')].forEach(function (m) {
            m.addEventListener('click', function (e) { if (e.target === m) { closePicDialogs(); } });
        });
        document.addEventListener('keydown', function (e) { if (e.key === 'Escape') { closePicDialogs(); } });

        function fill(u) {
            currentPic = u.picture || '';
            if (!$('pPicFile').value && !$('camData').value) { showPic(currentPic); }
            $('pName').value = u.name;
            $('pEmail').value = keepEmail !== '' ? keepEmail : (u.email || '');
            keepEmail = '';
            $('pDept').value = u.department || '-';
            if (u.email) { idEmail.value = u.email; }       // the registered email (page reloaded after an error)
            showRole(u.role);
            var role = $('pRole'), st = $('pStatus');
            role.textContent = u.role;
            role.className = 'badge ' + (u.role === 'admin' ? 'role-admin' : 'role-employee');
            st.textContent = u.status;
            var s = String(u.status).toLowerCase();
            st.className = 'badge ' + (s === 'active' ? 'st-ok' : (s === 'on leave' ? 'st-warn' : 'st-bad'));
        }

        // find the user for the typed Device User ID
        function lookup() {
            var v = dev.value.trim();
            if (v === '') { seq++; spinner.classList.remove('on'); setFound(false); msg(''); return; }
            if (!/^\d{1,10}$/.test(v)) { seq++; spinner.classList.remove('on'); setFound(false); msg('Device User ID must be a number.', 'err'); return; }
            var mine = ++seq;
            spinner.classList.add('on');
            var body = new URLSearchParams();
            body.set('action', 'lookup');
            body.set('csrf', $('csrf').value);
            body.set('device_user_id', v);
            fetch(location.pathname, { method: 'POST', body: body, credentials: 'same-origin' })
                .then(function (r) { return r.json(); })
                .then(function (d) {
                    if (mine !== seq) { return; }
                    spinner.classList.remove('on');
                    if (d.ok) {
                        var wasVerified = verified;
                        if (lastDev !== v || (!d.verified && wasVerified)) { resetOtpUI(); lastDev = v; }
                        fill(d.user); setFound(true); setVerified(!!d.verified);
                        msg(d.verified ? 'User found. Enter your new password below.' : 'User found. Verify your email to continue.', 'ok');
                    }
                    else { setFound(false); msg(d.msg || 'User not found.', 'err'); }
                })
                .catch(function () {
                    if (mine !== seq) { return; }
                    spinner.classList.remove('on');
                    setFound(false);
                    msg('Could not search. Please try again.', 'err');
                });
        }

        // step 1: email -> admin or employee
        var eseq = 0, etimer = null;
        function resetToStart() {
            dev.value = ''; devWrap.hidden = true; showRole('');
            setFound(false); msg('');
        }
        function lookupEmail() {
            var v = idEmail.value.trim();
            if (v === '') { eseq++; spinner.classList.remove('on'); resetToStart(); emsg(''); return; }
            if (!idEmail.checkValidity()) { eseq++; spinner.classList.remove('on'); resetToStart(); emsg('Please enter a valid email address.', 'err'); return; }
            var mine = ++eseq;
            spinner.classList.add('on');
            var body = new URLSearchParams();
            body.set('action', 'lookup_email');
            body.set('csrf', $('csrf').value);
            body.set('email', v);
            fetch(location.pathname, { method: 'POST', body: body, credentials: 'same-origin' })
                .then(function (r) { return r.json(); })
                .then(function (d) {
                    if (mine !== eseq) { return; }
                    spinner.classList.remove('on');
                    if (!d.ok) { resetToStart(); emsg(d.msg || 'Account not found.', 'err'); return; }
                    showRole(d.role);
                    if (d.allowed && d.device_user_id) {
                        emsg('Admin account found. Continue below.', 'ok');
                        devWrap.hidden = false;
                        dev.value = d.device_user_id;
                        lookup();                       // from here the steps are the same as before
                    } else {
                        dev.value = ''; devWrap.hidden = true; setFound(false); msg('');
                        emsg('This is an employee account. Password reset is available for admin accounts only - please contact your administrator.', 'err');
                    }
                })
                .catch(function () {
                    if (mine !== eseq) { return; }
                    spinner.classList.remove('on');
                    resetToStart();
                    emsg('Could not search. Please try again.', 'err');
                });
        }
        idEmail.addEventListener('input', function () {
            clearTimeout(etimer);
            etimer = setTimeout(lookupEmail, 500);
        });
        idEmail.addEventListener('keydown', function (e) {
            if (e.key === 'Enter') { e.preventDefault(); clearTimeout(etimer); lookupEmail(); }
        });

        dev.addEventListener('input', function () {
            dev.value = dev.value.replace(/\D/g, '');          // digits only
            clearTimeout(timer);
            timer = setTimeout(lookup, 450);
        });
        dev.addEventListener('keydown', function (e) {
            if (e.key === 'Enter') { e.preventDefault(); clearTimeout(timer); lookup(); }
        });

        // password strength + matching
        function strength(p) {
            if (!p) { return 0; }
            var s = 0;
            if (p.length >= MIN) { s++; }
            if (p.length >= 12) { s++; }
            if (/[a-z]/.test(p) && /[A-Z]/.test(p) && /\d/.test(p)) { s++; }
            if (/[^A-Za-z0-9]/.test(p)) { s++; }
            if (p.length < MIN) { s = Math.min(s, 1) || 1; }
            return Math.min(4, Math.max(1, s));
        }
        function check() {
            var a = pw1.value, b = pw2.value, s = strength(a);
            meter.className = 'meter' + (s ? ' s' + s : '');
            meterLabel.textContent = s ? ['', 'Weak', 'Fair', 'Good', 'Strong'][s] : 'Password strength';
            var same = b !== '' && a === b;
            if (b === '') { matchMsg.textContent = ''; matchMsg.className = 'hint'; }
            else if (same) { matchMsg.textContent = 'Passwords match.'; matchMsg.className = 'hint ok'; }
            else { matchMsg.textContent = 'Passwords do not match yet.'; matchMsg.className = 'hint err'; }
            var mailOk = found && $('pEmail').value.trim() !== '' && $('pEmail').checkValidity();
            btn.disabled = !(found && verified && mailOk && a.length >= MIN && same);
        }
        $('pEmail').addEventListener('input', check);
        pw1.addEventListener('input', check);
        pw2.addEventListener('input', check);

        // show / hide password
        Array.prototype.forEach.call(document.querySelectorAll('.eye'), function (b) {
            b.addEventListener('click', function () {
                var f = $(b.getAttribute('data-target'));
                var show = f.type === 'password';
                f.type = show ? 'text' : 'password';
                b.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
                b.style.color = show ? 'var(--gold)' : '';
            });
        });

        $('resetForm').addEventListener('submit', function () {
            btn.disabled = true;
            btn.textContent = 'Updating...';
        });

        // page reloaded after an error: look the user up again
        if (dev.value.trim() !== '') { devWrap.hidden = false; lookup(); }
    })();
    </script>

<?php endif; ?>

</div>
</body>
</html>
