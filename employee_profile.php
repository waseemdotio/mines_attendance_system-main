<?php
session_start();
include 'db.php';
include 'qr_config.php';

if (!isset($_SESSION['device_user_id'])) {
    header("Location: login.php");
    exit;
}

function h($v) { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }

// Only the logged-in employee's own profile is ever loaded (the id comes from the session, never from the URL)
$user_id = $_SESSION['device_user_id'];

// Fetch user data
$stmt = $conn->prepare("SELECT name, email, department, profile_picture FROM users WHERE device_user_id = ?");
$stmt->bind_param("i", $user_id);
$stmt->execute();
$user = $stmt->get_result()->fetch_assoc();
$stmt->close();

if (!$user) {
    die("Employee not found.");
}

// ---- values for the card ----
date_default_timezone_set('Asia/Karachi');
$role    = (string)($_SESSION['role'] ?? 'employee');
$qrUrl   = qr_status_url($user_id);
$initial = mb_strtoupper(mb_substr(trim((string)($user['name'] ?? '')), 0, 1)) ?: '?';
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Employee Profile | <?php echo h($user['name']); ?></title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script>
    <style>
        :root {
            --obsidian: #221f1c; --charcoal: #34302b; --copper: #b5703a; --copper-deep: #8c4f22;
            --gold: #e0a93b; --sand: #f4eee3; --line: #e8dfcd; --stone: #7a7166;
        }
        * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
        body { margin: 0; font-family: 'Segoe UI', Tahoma, Arial, sans-serif; background: #e9e2d3; color: var(--obsidian); }

        .navbar-mm { background: var(--obsidian) !important; border-bottom: 2px solid var(--gold); }
        .navbar-mm .navbar-brand { color: var(--gold); font-weight: 700; }
        .navbar-mm .nav-link { color: #eadfca; }
        .navbar-mm .nav-link.active { color: var(--gold); }

        .toolbar { display: flex; gap: .6rem; justify-content: center; align-items: center; padding: 1rem; flex-wrap: wrap; }
        .pbtn { border: 0; border-radius: 999px; padding: .6rem 1.4rem; font-weight: 700; cursor: pointer; font-size: 1rem; text-decoration: none; display: inline-block; }
        .pbtn-print { background: var(--copper); color: #fff; }
        .pbtn-back  { background: var(--charcoal); color: #fff; }
        .pbtn:hover { filter: brightness(1.08); color: #fff; }

        /* ---------- the card (same look as employee_card.php) ---------- */
        .id-card {
            width: 100mm;
            max-width: 100%;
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
        .id-card .card-head { background: linear-gradient(100deg, var(--obsidian), var(--charcoal)); color: #fff; text-align: center; padding: 5mm 4mm; border-bottom: 1.5mm solid var(--gold); }
        .id-card .card-head b { display: block; color: var(--gold); font-size: 4.2mm; letter-spacing: .3mm; }
        .id-card .card-head small { font-size: 3mm; opacity: .9; }

        .id-card .card-body { padding: 5mm 7mm 3mm; flex: 1; }
        .person { text-align: center; }
        .avatar { width: 20mm; height: 20mm; margin: 0 auto 2mm; border-radius: 5mm; overflow: hidden; background: linear-gradient(135deg, var(--copper), var(--gold)); color: #fff; font-size: 9mm; font-weight: 800; display: flex; align-items: center; justify-content: center; }
        .avatar img { width: 100%; height: 100%; object-fit: cover; display: block; }
        .person h2 { margin: 0; font-size: 5.6mm; }
        .person .role { display: inline-block; margin-top: 1mm; padding: .6mm 3mm; border-radius: 999px; background: #f8dfd7; color: #983520; font-size: 3mm; font-weight: 700; }
        .person .role.user { background: #d8efe7; color: #1f5c4a; }

        .id-card table { width: 100%; border-collapse: collapse; margin-top: 4mm; }
        .id-card td { padding: 1.6mm 0; border-bottom: .3mm solid #f1e9d9; font-size: 3.3mm; vertical-align: top; background: transparent; }
        .id-card tr:last-child td { border-bottom: 0; }
        .id-card td:first-child { color: var(--stone); width: 36%; }
        .id-card td:last-child { font-weight: 600; word-break: break-all; }

        .qr-box { text-align: center; padding: 2mm 5mm 5mm; }
        #qrcode { display: inline-block; padding: 2mm; background: #fff; border: .3mm solid var(--line); border-radius: 2mm; line-height: 0; }
        #qrcode img, #qrcode canvas { width: 46mm !important; height: 46mm !important; }
        .qr-box p { margin: 2mm 0 0; font-size: 2.9mm; color: var(--stone); }


        .wrap-pad { padding: 0 12px; }

        @media print {
            @page { size: A4 portrait; margin: 10mm; }
            body { background: #fff; }
            .navbar, .toolbar, .wrap-pad { display: none !important; }
            .id-card { box-shadow: none; margin: 0 auto; page-break-inside: avoid; }
        }
    </style>
</head>
<body>

    <!-- Navbar -->
    <nav class="navbar navbar-expand-lg navbar-dark navbar-mm">
        <div class="container">
            <a class="navbar-brand" href="admin_dashboard.php">Dashboard</a>
            <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navbarNav">
                <span class="navbar-toggler-icon"></span>
            </button>
            <div class="collapse navbar-collapse" id="navbarNav">
                <ul class="navbar-nav ms-auto">
                    <li class="nav-item"><a class="nav-link active" href="employee_profile.php">Profile</a></li>
                    <li class="nav-item"><a href="logout.php" class="nav-link btn btn-danger btn-sm">Logout</a></li>
                </ul>
            </div>
        </div>
    </nav>

    <div class="toolbar">
        <button class="pbtn pbtn-print" type="button" onclick="window.print()">🖨️ Print Card</button>
        <a class="pbtn pbtn-back" href="employee_status.php?id=<?php echo urlencode((string)$user_id); ?>&amp;t=<?php echo urlencode(qr_token($user_id)); ?>" target="_blank">📋 Attendance Page</a>
        <a class="pbtn pbtn-back" href="employee_dashboard.php">← Back</a>
    </div>

    <!-- Profile card (shows only the employee who is logged in) -->
    <div class="wrap-pad">
    <div class="id-card">
        <div class="card-head">
            <b>MINES &amp; MINERALS DEPARTMENT</b>
            <small>Biometric Online Attendance</small>
        </div>

        <div class="card-body">
            <div class="person">
                <div class="avatar" id="avatarBox">
                    <?php if (!empty($user['profile_picture'])): ?>
                        <img src="uploads/<?php echo h($user['profile_picture']); ?>" id="profilePreview" alt="Profile picture">
                    <?php else: ?>
                        <?php echo h($initial); ?>
                    <?php endif; ?>
                </div>
                <h2><?php echo h($user['name']); ?></h2>
                <span class="role <?php echo ($role === 'admin') ? '' : 'user'; ?>"><?php echo h(ucfirst($role)); ?></span>
            </div>

            <table>
                <tr><td>User ID</td><td><?php echo h($user_id); ?></td></tr>
                <tr><td>Name</td><td><?php echo h($user['name']); ?></td></tr>
                <tr><td>Department</td><td><?php echo h($user['department'] ?? '') ?: 'N/A'; ?></td></tr>
                <tr><td>Email</td><td><?php echo h($user['email'] ?? '') ?: 'N/A'; ?></td></tr>
                <tr><td>Role</td><td><?php echo h(ucfirst($role)); ?></td></tr>
            </table>
        </div>

        <div class="qr-box">
            <div id="qrcode"></div>
            <p>Scan to open attendance details (Present / Absent today)</p>
        </div>
    </div>
    </div>

    <script>
        // QR code of the card (opens this employee's attendance page)
        new QRCode(document.getElementById('qrcode'), {
            text: <?php echo json_encode($qrUrl); ?>,
            width: 400,
            height: 400,
            correctLevel: QRCode.CorrectLevel.M
        });
    </script>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
