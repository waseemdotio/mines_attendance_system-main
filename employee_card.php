<?php
// employee_card.php - printable employee card with QR code (admin only)
session_start();
include 'db.php';
include 'qr_config.php';

if (!isset($_SESSION['device_user_id']) || $_SESSION['role'] !== 'admin') {
    header("Location: login.php");
    exit;
}

function h($v) { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }

$id = isset($_GET['id']) ? trim((string)$_GET['id']) : '';
if ($id === '') {
    die("Employee not specified.");
}

$stmt = $conn->prepare("SELECT * FROM device_users WHERE device_user_id = ? LIMIT 1");
$stmt->bind_param('s', $id);
$stmt->execute();
$user = $stmt->get_result()->fetch_assoc();
$stmt->close();

if (!$user) {
    die("Employee not found.");
}

date_default_timezone_set('Asia/Karachi');
$qrUrl  = qr_status_url($user['device_user_id']);
$badUrl = preg_match('#^https?://(localhost|127\\.|\\[?::1)#i', $qrUrl);
$initial = mb_strtoupper(mb_substr(trim((string)$user['name']), 0, 1)) ?: '?';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Employee Card | <?php echo h($user['name']); ?></title>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script>
    <style>
        :root {
            --obsidian: #221f1c; --charcoal: #34302b; --copper: #b5703a; --copper-deep: #8c4f22;
            --gold: #e0a93b; --sand: #f4eee3; --line: #e8dfcd; --stone: #7a7166;
        }
        * { box-sizing: border-box; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
        body { margin: 0; font-family: 'Segoe UI', Tahoma, Arial, sans-serif; background: #e9e2d3; color: var(--obsidian); }

        .toolbar { display: flex; gap: .6rem; justify-content: center; align-items: center; padding: 1rem; flex-wrap: wrap; }
        .btn { border: 0; border-radius: 999px; padding: .6rem 1.4rem; font-weight: 700; cursor: pointer; font-size: 1rem; text-decoration: none; }
        .btn-print { background: var(--copper); color: #fff; }
        .btn-back  { background: var(--charcoal); color: #fff; }
        .warn { max-width: 560px; margin: 0 auto 1rem; background: #fff3cd; border: 1px solid #e0c36a; color: #6b5200; padding: .7rem 1rem; border-radius: 10px; font-size: .9rem; }

        /* ---------- the card ---------- */
        .card {
            width: 100mm;
            min-height: 150mm;
            margin: 0 auto 2rem;
            background: #fffdf9;
            border: 1px solid var(--line);
            border-radius: 10mm;
            overflow: hidden;
            box-shadow: 0 14px 30px rgba(34,31,28,.25);
            display: flex;
            flex-direction: column;
        }
        .card-head { background: linear-gradient(100deg, var(--obsidian), var(--charcoal)); color: #fff; text-align: center; padding: 5mm 4mm; border-bottom: 1.5mm solid var(--gold); }
        .card-head b { display: block; color: var(--gold); font-size: 4.2mm; letter-spacing: .3mm; }
        .card-head small { font-size: 3mm; opacity: .9; }

        .card-body { padding: 5mm 7mm 3mm; flex: 1; }
        .person { text-align: center; }
        .avatar { width: 20mm; height: 20mm; margin: 0 auto 2mm; border-radius: 5mm; background: linear-gradient(135deg, var(--copper), var(--gold)); color: #fff; font-size: 9mm; font-weight: 800; display: flex; align-items: center; justify-content: center; }
        .person h2 { margin: 0; font-size: 5.6mm; }
        .person .role { display: inline-block; margin-top: 1mm; padding: .6mm 3mm; border-radius: 999px; background: #f8dfd7; color: #983520; font-size: 3mm; font-weight: 700; }
        .person .role.user { background: #d8efe7; color: #1f5c4a; }

        table { width: 100%; border-collapse: collapse; margin-top: 4mm; }
        td { padding: 1.6mm 0; border-bottom: .3mm solid #f1e9d9; font-size: 3.3mm; vertical-align: top; }
        tr:last-child td { border-bottom: 0; }
        td:first-child { color: var(--stone); width: 36%; }
        td:last-child { font-weight: 600; word-break: break-all; }

        .qr-box { text-align: center; padding: 2mm 5mm 5mm; }
        #qrcode { display: inline-block; padding: 2mm; background: #fff; border: .3mm solid var(--line); border-radius: 2mm; line-height: 0; }
        #qrcode img, #qrcode canvas { width: 46mm !important; height: 46mm !important; }
        .qr-box p { margin: 2mm 0 0; font-size: 2.9mm; color: var(--stone); }

        .card-foot { background: var(--sand); text-align: center; font-size: 2.8mm; color: var(--stone); padding: 2mm; border-top: .3mm solid var(--line); }

        @media print {
            @page { size: A4 portrait; margin: 10mm; }
            body { background: #fff; }
            .toolbar, .warn { display: none !important; }
            .card { box-shadow: none; margin: 0 auto; page-break-inside: avoid; }
        }
    </style>
</head>
<body>

<div class="toolbar">
    <button class="btn btn-print" onclick="window.print()">🖨️ Print Card</button>
    <a class="btn btn-back" href="employee_status.php?id=<?php echo urlencode($user['device_user_id']); ?>" target="_blank">📋 Attendance Page</a>
    <a class="btn btn-back" href="device_users.php">← Back</a>
</div>



<div class="warn" style="<?php echo $badUrl ? '' : 'background:#e7f4ee;border-color:#8cc3ac;color:#1f5c4a'; ?>">
    <?php if ($badUrl): ?>
        ⚠️ The QR points to <b><?php echo h($qrUrl); ?></b> – a phone cannot open this. Set <b>QR_BASE_URL</b> in <b>qr_config.php</b> to the computer's network address (e.g. http://192.168.1.10/folder).
    <?php else: ?>
        Phones will open: <b><?php echo h(qr_base_url()); ?></b> &nbsp;(phone and computer must be on the same WiFi)
    <?php endif; ?>
</div>

<div class="card">
    <div class="card-head">
        <b>MINES &amp; MINERALS DEPARTMENT</b>
        <small>Biometric Online Attendance</small>
    </div>

    <div class="card-body">
        <div class="person">
            <div class="avatar"><?php echo h($initial); ?></div>
            <h2><?php echo h($user['name']); ?></h2>
            <span class="role <?php echo ($user['role'] === 'admin') ? '' : 'user'; ?>"><?php echo h(ucfirst((string)$user['role'])); ?></span>
        </div>

        <table>
            <tr><td>User ID</td><td><?php echo h($user['device_user_id']); ?></td></tr>
            <tr><td>Name</td><td><?php echo h($user['name']); ?></td></tr>
            <tr><td>Department</td><td><?php echo h($user['department'] ?? '') ?: 'N/A'; ?></td></tr>
            <tr><td>Email</td><td><?php echo h($user['email'] ?? '') ?: 'N/A'; ?></td></tr>
            <tr><td>Role</td><td><?php echo h(ucfirst((string)$user['role'])); ?></td></tr>
        </table>
    </div>

    <div class="qr-box">
        <div id="qrcode"></div>
        <p>Scan to open attendance details (Present / Absent today)</p>
    </div>

    <div class="card-foot">Issued: <?php echo h(date('d M Y')); ?></div>
</div>

<script>
    new QRCode(document.getElementById('qrcode'), {
        text: <?php echo json_encode($qrUrl); ?>,
        width: 400,
        height: 400,
        correctLevel: QRCode.CorrectLevel.M
    });
</script>
</body>
</html>
