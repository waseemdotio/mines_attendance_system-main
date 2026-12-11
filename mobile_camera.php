<?php
// mobile_camera.php - the Register form (login.php) takes the profile photo from a phone by QR code
if (session_status() !== PHP_SESSION_ACTIVE) {
    session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax']);
    session_start();
}
header('Cache-Control: no-store');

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
    if (!hash_equals(($_SESSION['reg_csrf'] ?? '-'), (string)($_POST['csrf'] ?? ''))) {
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

http_response_code(404);
echo 'Not found';
