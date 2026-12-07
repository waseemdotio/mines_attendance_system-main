<?php
// employee_status.php
// Opened when someone scans the QR code on an employee card.
// Shows: today Present/Absent, employee details and the FULL attendance table till today.
// Protected by an ENCRYPTED link (?q=...) - no login needed on the phone.
// After the first open the address bar is cleaned (no id / code visible) and the
// employee is remembered in the session. A phone can only see THIS page.

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax']);
    session_start();
}
include_once 'db.php';
include_once 'qr_config.php';
require_once __DIR__ . '/qr_token.php';   // encrypted address helpers (shared with login.php)

date_default_timezone_set('Asia/Karachi');

function h($v) { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }

// leave proof (uploaded in leaves_record.php, stored in uploads/): picture thumbnail, or a link for other files
function proofHtml($file) {
    $file = trim((string)$file);
    if ($file === '') return '<span style="color:#7a7166">No Proof</span>';
    $url = 'uploads/' . rawurlencode($file);
    $ext = strtolower(pathinfo($file, PATHINFO_EXTENSION));
    if (in_array($ext, ['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp'], true)) {
        return '<a href="' . h($url) . '" target="_blank"><img class="proof-img" src="' . h($url) . '" alt="Leave proof"></a>';
    }
    return '<a class="proof-link" href="' . h($url) . '" target="_blank">View</a>';
}

$isAdmin = (isset($_SESSION['device_user_id']) && ($_SESSION['role'] ?? '') === 'admin');

// admin (logged in) may open any employee by id; everybody else needs the encrypted QR link
$id = '';
if ($isAdmin && isset($_REQUEST['id']) && trim((string)$_REQUEST['id']) !== '') {
    $id = trim((string)$_REQUEST['id']);
    if ($_SERVER['REQUEST_METHOD'] === 'GET') {          // remembered, so the address bar can show an ENCRYPTED address
        $_SESSION['adm_emp'] = $id;
        $_SESSION['adm_seq'] = isset($_GET['s']) ? (int)$_GET['s'] : -1;
    }
} elseif ($isAdmin && empty($_GET['q']) && !empty($_SESSION['adm_emp'])) {
    $id = (string)$_SESSION['adm_emp'];                  // admin page opened through the encrypted address
} else {
    if (!empty($_GET['q'])) { unset($_SESSION['adm_emp'], $_SESSION['adm_seq']); }   // admin testing a card link
    $resolved = qr_resolve_employee();   // validates ?q=..., logs the scan, redirects to the ENCRYPTED address
    if ($resolved !== null) $id = $resolved;
}

if ($id === '') {
    http_response_code(403);
    die('<h3 style="font-family:sans-serif;text-align:center;margin-top:3rem">Link expired. Please scan the QR code on your card again.</h3>');
}

// The address of this page is shown ENCRYPTED (like the login page).
// Opened by its real name (employee_status.php) -> one redirect to the encrypted address.
// (The employee is remembered in the session, so the address itself holds no id.)
if ($_SERVER['REQUEST_METHOD'] === 'GET' && function_exists('openssl_encrypt') && function_exists('openssl_decrypt')) {
    $qrReqPath = (string)parse_url((string)$_SERVER['REQUEST_URI'], PHP_URL_PATH);
    if (stripos($qrReqPath, 'employee_status.php') !== false) {
        $qrStatusToken = qrx_encrypt('status');
        if ($qrStatusToken !== null) {
            qrx_redirect_to($qrStatusToken);
            exit;
        }
    }
}

$today      = date('Y-m-d');
$monthStart = date('Y-m-01');
$validFrom  = QR_VALID_FROM;

/* ------------------------------------------------------------------
   "Refresh from Machine" (AJAX).
   - all valid records of THIS employee are read from the machine
   - last 3 days of everybody (so working days stay correct)
------------------------------------------------------------------- */
if (isset($_POST['refresh'])) {
    header('Content-Type: application/json; charset=utf-8');

    // do not hit the machine more than once every 30 seconds
    $lockFile = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'attendance_machine_refresh.txt';
    if (file_exists($lockFile) && (time() - (int)@file_get_contents($lockFile)) < 30) {
        echo json_encode(['ok' => true, 'msg' => 'Data was refreshed a few seconds ago.', 'added' => 0]);
        exit;
    }

    try {
        @set_time_limit(180);
        include_once 'ZKLib.php';

        $zk = new ZKLib(QR_MACHINE_IP, QR_MACHINE_PORT);
        if (!$zk->connect()) {
            echo json_encode(['ok' => false, 'msg' => 'Unable to connect to the machine.']);
            exit;
        }

        $logs = $zk->getAttendance();
        $zk->disconnect();
        file_put_contents($lockFile, (string)time());

        $fromDate = date('Y-m-d', strtotime('-3 days'));

        // records that already exist (so nothing is saved twice)
        $existing = [];
        $q = $conn->prepare("SELECT uid, device_user_id, date, time, type FROM attendance WHERE device_user_id = ? OR date >= ?");
        $q->bind_param('ss', $id, $fromDate);
        $q->execute();
        $rs = $q->get_result();
        while ($e = $rs->fetch_assoc()) {
            $existing[$e['uid'] . '|' . $e['device_user_id'] . '|' . $e['date'] . '|' . $e['time'] . '|' . $e['type']] = true;
        }
        $q->close();

        $ins = $conn->prepare("INSERT IGNORE INTO attendance (uid, device_user_id, state, date, time, type) VALUES (?, ?, ?, ?, ?, ?)");
        $added = 0;

        if (is_array($logs)) {
            foreach ($logs as $rec) {
                $uid   = $rec['uid'] ?? null;
                $devId = $rec['id'] ?? null;
                $state = $rec['state'] ?? null;
                $ts    = $rec['timestamp'] ?? null;
                $type  = $rec['type'] ?? null;
                if (!$uid || !$devId || !$ts || $type === null) continue;

                $d = date('Y-m-d', strtotime($ts));
                $t = date('H:i:s', strtotime($ts));

                // ignore wrong dates (machine clock error / future dates)
                if ($d < $validFrom || $d > $today) continue;

                // keep: this employee (all dates) OR anybody in the last 3 days
                if ((string)$devId !== $id && $d < $fromDate) continue;

                $key = $uid . '|' . $devId . '|' . $d . '|' . $t . '|' . $type;
                if (isset($existing[$key])) continue;

                $uid = (string)$uid; $devId = (string)$devId; $state = (string)$state; $type = (string)$type;
                $ins->bind_param('ssssss', $uid, $devId, $state, $d, $t, $type);
                $ins->execute();
                $existing[$key] = true;
                $added++;
            }
        }
        $ins->close();
        echo json_encode(['ok' => true, 'msg' => 'Updated from machine. New records: ' . $added, 'added' => $added]);
    } catch (Throwable $e) {
        echo json_encode(['ok' => false, 'msg' => 'Machine error: ' . $e->getMessage()]);
    }
    exit;
}

/* ------------------------------------------------------------------
   Load the employee
------------------------------------------------------------------- */
$stmt = $conn->prepare("SELECT * FROM device_users WHERE device_user_id = ? LIMIT 1");
$stmt->bind_param('s', $id);
$stmt->execute();
$user = $stmt->get_result()->fetch_assoc();
$stmt->close();

if (!$user) {
    http_response_code(404);
    die('<h3 style="font-family:sans-serif;text-align:center;margin-top:3rem">Employee not found.</h3>');
}

/* ---- Holidays (weekends + occasional leaves) ---- */
$occ = qr_load_holidays($conn);

/* ---- This employee's attendance, one row per date ---- */
$present = [];   // date => [first, last, count, all punches]
$stmt = $conn->prepare(
    "SELECT date, MIN(time) AS first_t, MAX(time) AS last_t, COUNT(*) AS n,
            GROUP_CONCAT(time ORDER BY time SEPARATOR ', ') AS punches
     FROM attendance
     WHERE device_user_id = ? AND date >= ? AND date <= ?
     GROUP BY date"
);
$stmt->bind_param('sss', $id, $validFrom, $today);
$stmt->execute();
$res = $stmt->get_result();
while ($r = $res->fetch_assoc()) $present[$r['date']] = $r;
$stmt->close();

/* ---- Approved leaves of this employee, one entry per date ----
   leaves_record: a leave is 'approved' while it runs and becomes 'completed' automatically
   after its end date, so both statuses count as leave. pending / rejected do not. */
$leaveDates = [];   // date => [desc, range, status]
try {
    $lq = $conn->prepare("SELECT start_date, end_date, description, status, proof_image FROM leaves_record WHERE device_user_id = ? AND status IN ('approved', 'completed')");
    $lq->bind_param('s', $id);
    $lq->execute();
    $lres = $lq->get_result();
    while ($l = $lres->fetch_assoc()) {
        $range = ($l['start_date'] === $l['end_date']) ? $l['start_date'] : $l['start_date'] . ' to ' . $l['end_date'];
        $desc  = trim((string)$l['description']) !== '' ? trim((string)$l['description']) : 'No description';
        $c = new DateTime(max($l['start_date'], $validFrom));
        $e = new DateTime(min($l['end_date'], $today));
        while ($c <= $e) {
            $dk = $c->format('Y-m-d');
            // if two leaves cover the same day, keep the 'approved' one
            if (!isset($leaveDates[$dk]) || $l['status'] === 'approved') {
                $leaveDates[$dk] = ['desc' => $desc, 'range' => $range, 'status' => ucfirst((string)$l['status']), 'proof' => trim((string)($l['proof_image'] ?? ''))];
            }
            $c->modify('+1 day');
        }
    }
    $lq->close();
} catch (Throwable $e) {
    $leaveDates = [];
}

/* ---- Working days = every past valid date on which ANYONE has attendance ---- */
$workDates = [];
$stmt = $conn->prepare("SELECT DISTINCT date FROM attendance WHERE date >= ? AND date < ? ORDER BY date ASC");
$stmt->bind_param('ss', $validFrom, $today);
$stmt->execute();
$res = $stmt->get_result();
while ($r = $res->fetch_assoc()) {
    // holidays are not working days (nobody is absent on a holiday)
    if (qr_holiday_reason($r['date'], $occ) === null) $workDates[] = $r['date'];
}
$stmt->close();

// did ANYONE punch today?
$stmt = $conn->prepare("SELECT COUNT(*) AS n FROM attendance WHERE date = ?");
$stmt->bind_param('s', $today);
$stmt->execute();
$anyoneToday = ((int)$stmt->get_result()->fetch_assoc()['n'] > 0);
$stmt->close();

/* ---- Build the table rows ---- */
$firstDate = $present ? min(array_keys($present)) : null;
$lastDate  = $present ? max(array_keys($present)) : null;

$dates = [];
if ($firstDate !== null) {
    foreach ($workDates as $d) if ($d >= $firstDate) $dates[$d] = true;
    foreach ($present as $d => $_) $dates[$d] = true;

    // every holiday between the first attendance and today is shown too
    $cur = new DateTime($firstDate);
    $end = new DateTime($today);
    while ($cur <= $end) {
        $k = $cur->format('Y-m-d');
        if (qr_holiday_reason($k, $occ) !== null) $dates[$k] = true;
        $cur->modify('+1 day');
    }

    // approved leave days (from the first attendance day till today)
    foreach ($leaveDates as $d => $_) if ($d >= $firstDate && $d <= $today) $dates[$d] = true;
}
$dates[$today] = true;          // today is always shown
krsort($dates);                 // newest first

$lateLimit = '09:30:00';   // first punch after this time = Late
$rows = [];
$cntPresent = $cntAbsent = $monthPresent = $monthAbsent = $cntHoliday = $cntLate = $monthLate = $cntLeave = $monthLeave = 0;
foreach (array_keys($dates) as $d) {
    $isPresentDay = isset($present[$d]);
    $reason       = qr_holiday_reason($d, $occ);

    if ($isPresentDay)       $status = 'p';
    elseif ($reason !== null) $status = 'h';
    elseif (isset($leaveDates[$d])) $status = 'l';   // approved leave
    elseif ($d === $today)    $status = 'n';   // today, no punch yet: shown but not counted as absent
    else                      $status = 'a';

    // late = first punch after 09:30 (not checked on holidays)
    $isLate = ($isPresentDay && $reason === null && $present[$d]['first_t'] > $lateLimit);

    $remark = '';
    if ($reason !== null) {
        $remark = $isPresentDay ? 'Worked on holiday: ' . $reason : 'Holiday: ' . $reason;
    }

    if ($status === 'l') {
        $remark = 'Leave (' . $leaveDates[$d]['status'] . '): ' . $leaveDates[$d]['desc'] . ' (' . $leaveDates[$d]['range'] . ')';
    }

    $rows[] = [
        'date'    => $d,
        'day'     => date('D', strtotime($d)),
        'status'  => $status,
        'first'   => $isPresentDay ? substr($present[$d]['first_t'], 0, 5) : '--',
        'last'    => ($isPresentDay && $present[$d]['last_t'] !== $present[$d]['first_t']) ? substr($present[$d]['last_t'], 0, 5) : '--',
        'n'       => $isPresentDay ? (int)$present[$d]['n'] : 0,
        'punches' => $isPresentDay ? $present[$d]['punches'] : '',
        'today'   => ($d === $today),
        'remark'  => $remark,
        'late'    => $isLate,
        'lstatus' => ($status === 'l') ? $leaveDates[$d]['status'] : '',
        'proof'   => ($status === 'l') ? $leaveDates[$d]['proof'] : '',
    ];

    if ($status === 'p') {
        $cntPresent++;
        if ($d >= $monthStart) $monthPresent++;
        if ($isLate) { $cntLate++; if ($d >= $monthStart) $monthLate++; }
    } elseif ($status === 'l') {
        $cntLeave++;
        if ($d >= $monthStart) $monthLeave++;
    } elseif ($status === 'h') {
        $cntHoliday++;
    } elseif ($status === 'a') {          // today (status 'n') is not counted as absent
        $cntAbsent++;
        if ($d >= $monthStart) $monthAbsent++;
    }
}

$isPresentToday = isset($present[$today]);
$todayRow = $isPresentToday ? $present[$today] : null;
$todayHoliday = qr_holiday_reason($today, $occ);
$todayLeave   = (!$isPresentToday && $todayHoliday === null && isset($leaveDates[$today])) ? $leaveDates[$today] : null;

/* ---- How fresh is the data? ---- */
$stmt = $conn->prepare("SELECT date, time FROM attendance WHERE date >= ? AND date <= ? ORDER BY date DESC, time DESC LIMIT 1");
$stmt->bind_param('ss', $validFrom, $today);
$stmt->execute();
$latest = $stmt->get_result()->fetch_assoc();
$stmt->close();

$months = [];
foreach ($rows as $r) $months[substr($r['date'], 0, 7)] = true;
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <title><?php echo h($user['name']); ?> | Attendance Details</title>
    <style>
        :root {
            --obsidian: #221f1c; --charcoal: #34302b; --copper: #b5703a; --copper-deep: #8c4f22;
            --gold: #e0a93b; --green: #2f8068; --green-bg: #d8efe7; --red: #b4492d; --red-bg: #f8dfd7;
            --sand: #f4eee3; --line: #e8dfcd; --stone: #7a7166;
        }
        * { box-sizing: border-box; }
        body { margin: 0; font-family: 'Segoe UI', Tahoma, Arial, sans-serif; background: var(--sand); color: var(--obsidian); }
        .wrap { max-width: 1000px; margin: 0 auto; padding-bottom: 2rem; }
        .top { background: linear-gradient(100deg, var(--obsidian), var(--charcoal)); color: #fff; text-align: center; padding: 1.1rem 1rem; border-bottom: 4px solid var(--gold); }
        .top b { display: block; color: var(--gold); letter-spacing: .5px; font-size: 1.1rem; }
        .top small { opacity: .85; }
        .card { background: #fffdf9; border: 1px solid var(--line); border-radius: 16px; margin: 1rem; padding: 1.1rem; box-shadow: 0 8px 20px rgba(34,31,28,.08); }

        .who { display: flex; align-items: center; gap: .9rem; }
        .avatar { width: 56px; height: 56px; border-radius: 14px; background: linear-gradient(135deg, var(--copper), var(--gold)); color: #fff; font-weight: 800; font-size: 1.5rem; display: flex; align-items: center; justify-content: center; flex-shrink: 0; }
        .who h2 { margin: 0; font-size: 1.25rem; }
        .who span { color: var(--stone); font-size: .9rem; }
        .info td { padding: .45rem .2rem; border-bottom: 1px solid #f1e9d9; font-size: .93rem; }
        .info tr:last-child td { border-bottom: 0; }
        .info td:first-child { color: var(--stone); width: 40%; }
        .info td:last-child { font-weight: 600; }
        .info { width: 100%; border-collapse: collapse; margin-top: .7rem; }

        .status { text-align: center; border-radius: 16px; margin: 1rem; padding: 1.2rem; }
        .status.present { background: var(--green-bg); color: #1f5c4a; border: 2px solid var(--green); }
        .status.absent  { background: var(--red-bg);   color: #8e3420; border: 2px solid var(--red); }
        .status.leave   { background: #cfeadf; color: #1f5c4a; border: 2px solid #1f5c4a; }
        .status.holiday { background: #fbefd0; color: #7a5200; border: 2px solid var(--gold); }
        .status .big { font-size: 2rem; font-weight: 800; letter-spacing: 1px; }
        .status .sub { margin-top: .3rem; font-size: .95rem; }

        h3 { margin: 0 0 .7rem; font-size: 1.05rem; color: var(--copper-deep); }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: .6rem; }
        .box { background: var(--sand); border-radius: 12px; padding: .7rem; text-align: center; }
        .box b { display: block; font-size: 1.5rem; }
        .box small { color: var(--stone); }
        .box.red b { color: var(--red); }
        .box.clickable { cursor: pointer; border: 2px solid transparent; transition: transform .15s, border-color .15s; user-select: none; }
        .box.clickable:hover { transform: translateY(-2px); border-color: var(--gold); }
        .box.clickable.active { border-color: var(--copper); box-shadow: 0 4px 12px rgba(181,112,58,.35); }
        .box.late { background: #fff3b0; }
        .box.leave { background: #cfeadf; }
        .box.leave b { color: #1f5c4a; }
        .box.late b { color: #8a5d0a; }
        /* scroll animation: the NUMBER boxes slide up and fade in when they scroll into view (date boxes are not animated) */
        @keyframes boxIn { from { opacity: 0; transform: translateY(28px) scale(.9); } to { opacity: 1; transform: none; } }
        .box.clickable.sa-hide { opacity: 0; transform: translateY(28px) scale(.9); }
        .box.clickable.sa-run  { animation: boxIn .6s cubic-bezier(.2, .8, .2, 1) backwards; animation-delay: var(--sa-delay, 0s); }
        @media (prefers-reduced-motion: reduce) {
            .box.clickable.sa-hide { opacity: 1; transform: none; }
            .box.clickable.sa-run  { animation: none; }
        }
        .scope-note { font-size: .85rem; color: var(--stone); margin: 0 0 .6rem; }
        .box.green b { color: var(--green); }
        .note { font-size: .85rem; color: var(--stone); text-align: center; margin: .6rem 1rem 0; }

        .filters { display: flex; gap: .6rem; flex-wrap: wrap; margin-bottom: .8rem; }
        .filters select { padding: .45rem .7rem; border: 1px solid var(--line); border-radius: 8px; background: #fff; font-size: .9rem; }
        .table-scroll { overflow-x: auto; border: 1px solid var(--line); border-radius: 12px; }
        table.att { width: 100%; border-collapse: collapse; min-width: 860px; }
        table.att th { background: var(--obsidian); color: #fff; padding: .6rem .7rem; text-align: left; font-size: .85rem; white-space: nowrap; position: sticky; top: 0; }
        table.att td { padding: .55rem .7rem; border-bottom: 1px solid #f1e9d9; font-size: .9rem; }
        table.att tr.absent td { background: #fdf3ef; }
        table.att tr.holiday td { background: #fdf6e1; }
        table.att tr.late td { background: #fff3b0; }
        table.att tr.leave td { background: #cfeadf; }
        table.att tr.today td { font-weight: 700; }
        .badge { display: inline-block; padding: .15rem .7rem; border-radius: 999px; font-size: .78rem; font-weight: 700; }
        .badge.p { background: var(--green-bg); color: #1f5c4a; }
        .badge.a { background: var(--red-bg); color: #8e3420; }
        .badge.h { background: #fbefd0; color: #7a5200; }
        .badge.l { background: #f5c518; color: #5c4300; }
        .badge.lv { background: #2f8068; color: #fff; }
        .proof-img { width: 64px; height: 64px; object-fit: cover; border-radius: 8px; border: 1px solid var(--line); display: block; }
        .proof-link { display: inline-block; padding: .2rem .8rem; border-radius: 999px; background: var(--sand); border: 1px solid var(--line); color: var(--copper-deep); font-weight: 600; font-size: .8rem; text-decoration: none; }
        .status .proof-img { margin: .6rem auto 0; width: 110px; height: 110px; }
        .lv-status { margin-top: 3px; font-size: .75rem; font-weight: 700; color: #1f5c4a; }
        .scroll-body { max-height: 560px; overflow-y: auto; }

        .btn { display: block; width: calc(100% - 2rem); max-width: 360px; margin: 1rem auto; padding: .85rem; border: 0; border-radius: 999px; background: var(--copper); color: #fff; font-weight: 700; font-size: 1rem; cursor: pointer; }
        .btn:disabled { opacity: .6; }
        #msg { text-align: center; font-size: .9rem; margin: 0 1rem; min-height: 1.2rem; }
    </style>
</head>
<body>
<div class="wrap">
    <div class="top">
        <b>MINES &amp; MINERALS DEPARTMENT</b>
        <small>Biometric Online Attendance</small>
    </div>

    <?php if ($isAdmin): ?>
        <div style="text-align:center;margin:.9rem">
            <a class="btn" style="display:inline-block;width:auto;max-width:none;margin:.2rem;padding:.6rem 1.3rem;text-decoration:none" href="scan_attendance.php">📷 Scan Next Card</a>
            <a class="btn" style="display:inline-block;width:auto;max-width:none;margin:.2rem;padding:.6rem 1.3rem;text-decoration:none;background:var(--charcoal)" href="device_users.php">← Back</a>
        </div>
    <?php endif; ?>

    <!-- Today -->
    <?php
        if ($isPresentToday)         { $stCls = 'present'; $stTxt = '✔ PRESENT TODAY'; }
        elseif ($todayHoliday !== null) { $stCls = 'holiday'; $stTxt = '🎉 HOLIDAY TODAY'; }
        elseif ($todayLeave !== null)   { $stCls = 'leave';   $stTxt = '🌴 ON LEAVE TODAY'; }
        else                          { $stCls = 'absent';  $stTxt = '✖ ABSENT TODAY'; }
    ?>
    <div class="status <?php echo $stCls; ?>">
        <div class="big"><?php echo $stTxt; ?></div>
        <div class="sub">
            <?php echo h(date('l, d M Y')); ?><br>
            <?php if ($isPresentToday): ?>
                First punch: <b><?php echo h(substr($todayRow['first_t'], 0, 5)); ?></b>
                &nbsp;|&nbsp; Last punch: <b><?php echo h(substr($todayRow['last_t'], 0, 5)); ?></b>
                <?php if ($todayHoliday !== null): ?><br>Worked on holiday: <?php echo h($todayHoliday); ?><?php endif; ?>
            <?php elseif ($todayHoliday !== null): ?>
                <b><?php echo h($todayHoliday); ?></b>
            <?php elseif ($todayLeave !== null): ?>
                Status: <b><?php echo h($todayLeave['status']); ?></b><br>
                <b><?php echo h($todayLeave['desc']); ?></b> (<?php echo h($todayLeave['range']); ?>)
                <?php if ($todayLeave['proof'] !== ''): ?><?php echo proofHtml($todayLeave['proof']); ?><?php endif; ?>
            <?php else: ?>
                No punch recorded today.
            <?php endif; ?>
        </div>
    </div>
    <?php if (!$isPresentToday && $todayHoliday === null && $todayLeave === null && !$anyoneToday): ?>
        <p class="note">Nobody has punched today yet, so the data may not be updated. Tap "Refresh from Machine".</p>
    <?php endif; ?>

    <!-- Employee info -->
    <div class="card">
        <div class="who">
            <div class="avatar"><?php echo h(mb_strtoupper(mb_substr(trim((string)$user['name']), 0, 1)) ?: '?'); ?></div>
            <div>
                <h2><?php echo h($user['name']); ?></h2>
                <span><?php echo h(ucfirst((string)$user['role'])); ?></span>
            </div>
        </div>
        <table class="info">
            <tr><td>Device User ID</td><td><?php echo h($user['device_user_id']); ?></td></tr>
            <tr><td>Name</td><td><?php echo h($user['name']); ?></td></tr>
            <tr><td>Department</td><td><?php echo h($user['department'] ?? '') ?: 'N/A'; ?></td></tr>
            <tr><td>Email</td><td style="word-break:break-all"><?php echo h($user['email'] ?? '') ?: 'N/A'; ?></td></tr>
            <tr><td>Role</td><td><?php echo h(ucfirst((string)$user['role'])); ?></td></tr>
        </table>
    </div>

    <!-- Summary -->
    <div class="card">
        <h3>Attendance Summary</h3>
        <?php if ($present): ?>
            <p class="scope-note" id="scopeNote">Tap any box to see its detail in the table below. Use the month menu to change the numbers.</p>
            <div class="grid" id="summaryGrid">
                <div class="box green clickable" data-card="tp" data-status="p" data-scope="all" data-label="Total Days Present"><b><?php echo $cntPresent; ?></b><small>Total Days Present</small></div>
                <div class="box red clickable" data-card="ta" data-status="a" data-scope="all" data-label="Total Days Absent"><b><?php echo $cntAbsent; ?></b><small>Total Days Absent</small></div>
                <div class="box leave clickable" data-card="tv" data-status="l" data-scope="all" data-label="Total Leave Days"><b><?php echo $cntLeave; ?></b><small>Total Leave Days</small></div>
                <div class="box late clickable" data-card="tl" data-status="late" data-scope="all" data-label="Total Late Days (after 9:30)"><b><?php echo $cntLate; ?></b><small>Total Late Days (after 9:30)</small></div>
                <div class="box green clickable" data-card="mp" data-status="p" data-scope="cur" data-label="Present"><b><?php echo $monthPresent; ?></b><small>This Month Present</small></div>
                <div class="box red clickable" data-card="ma" data-status="a" data-scope="cur" data-label="Absent"><b><?php echo $monthAbsent; ?></b><small>This Month Absent</small></div>
                <div class="box leave clickable" data-card="mv" data-status="l" data-scope="cur" data-label="Leave"><b><?php echo $monthLeave; ?></b><small>This Month Leave</small></div>
                <div class="box late clickable" data-card="ml" data-status="late" data-scope="cur" data-label="Late (after 9:30)"><b><?php echo $monthLate; ?></b><small>This Month Late (after 9:30)</small></div>
                <div class="box clickable" data-card="th" data-status="h" data-scope="all" data-label="Holidays (off days)" style="background:#fbefd0"><b style="color:var(--copper-deep)"><?php echo $cntHoliday; ?></b><small>Holidays (off days)</small></div>
                <div class="box"><b style="font-size:1.05rem"><?php echo h($firstDate); ?></b><small>First Attendance Date</small></div>
                <div class="box"><b style="font-size:1.05rem"><?php echo h($lastDate); ?></b><small>Last Attendance Date</small></div>
            </div>
        <?php else: ?>
            <p style="margin:0;color:var(--stone)">No attendance record found for this employee.</p>
        <?php endif; ?>
    </div>

    <!-- Full attendance table -->
    <div class="card">
        <h3>Complete Attendance Detail (till today)</h3>

        <div class="filters">
            <select id="fMonth">
                <option value="">All months</option>
                <?php foreach (array_keys($months) as $m): ?>
                    <option value="<?php echo h($m); ?>"><?php echo h(date('F Y', strtotime($m . '-01'))); ?></option>
                <?php endforeach; ?>
            </select>
            <select id="fStatus">
                <option value="">Present &amp; Absent</option>
                <option value="p">Present only</option>
                <option value="late">Late only (after 9:30)</option>
                <option value="l">Leave only</option>
                <option value="a">Absent only</option>
                <option value="h">Holidays only</option>
            </select>
        </div>

        <div class="table-scroll scroll-body">
            <table class="att">
                <thead>
                    <tr>
                        <th>#</th>
                        <th>Date</th>
                        <th>Day</th>
                        <th>Status</th>
                        <th>Check-in</th>
                        <th>Check-out</th>
                        <th>Punches</th>
                        <th>All Punch Times</th>
                        <th>Remarks / Holiday Reason</th>
                        <th>Leave Proof</th>
                    </tr>
                </thead>
                <tbody id="attBody">
                    <?php foreach ($rows as $r): ?>
                        <?php
                            $rowCls = ($r['status'] === 'a' || $r['status'] === 'n') ? 'absent' : (($r['status'] === 'h') ? 'holiday' : (($r['status'] === 'l') ? 'leave' : ($r['late'] ? 'late' : '')));
                            $badge  = ['p' => ['p', 'Present'], 'a' => ['a', 'Absent'], 'n' => ['a', 'Absent'], 'h' => ['h', 'Holiday'], 'l' => ['lv', 'Leave']][$r['status']];
                            if ($r['late']) $badge = ['l', 'Late'];
                        ?>
                        <tr class="<?php echo $rowCls; ?> <?php echo $r['today'] ? 'today' : ''; ?>"
                            data-month="<?php echo h(substr($r['date'], 0, 7)); ?>"
                            data-status="<?php echo $r['status']; ?>"
                            data-late="<?php echo $r['late'] ? '1' : '0'; ?>">
                            <td></td>
                            <td><?php echo h($r['date']); ?><?php echo $r['today'] ? ' (Today)' : ''; ?></td>
                            <td><?php echo h($r['day']); ?></td>
                            <td><span class="badge <?php echo $badge[0]; ?>"><?php echo $badge[1]; ?></span><?php if ($r['lstatus'] !== ''): ?><div class="lv-status"><?php echo h($r['lstatus']); ?></div><?php endif; ?></td>
                            <td><?php echo h($r['first']); ?></td>
                            <td><?php echo h($r['last']); ?></td>
                            <td><?php echo (int)$r['n']; ?></td>
                            <td><?php echo h($r['punches'] ?: '--'); ?></td>
                            <td style="min-width:200px;white-space:normal"><?php echo h($r['remark'] ?: '--'); ?></td>
                            <td><?php echo ($r['status'] === 'l') ? proofHtml($r['proof']) : '--'; ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <p class="note" id="rowCount"></p>
    </div>

    <button class="btn" id="refreshBtn" type="button">🔄 Refresh from Machine</button>
    <div id="msg"></div>
    <p class="note">
        Last record in system:
        <?php echo $latest ? h($latest['date'] . ' ' . substr($latest['time'], 0, 5)) : 'none'; ?><br>
        Page opened: <?php echo h(date('d M Y, H:i')); ?>
    </p>
</div>

<script>
// ---- summary boxes + table filters ----
var CUR_MONTH = <?php echo json_encode(date('Y-m')); ?>;
var overrideMonth = null;      // set when a "This Month" box is tapped
var activeCard = null;

function matchStatus(tr, s) {
    if (!s) return true;
    if (s === 'late') return tr.dataset.late === '1';
    return tr.dataset.status === s;
}
function countRows(month, s) {
    var n = 0;
    document.querySelectorAll('#attBody tr').forEach(function (tr) {
        if ((!month || tr.dataset.month === month) && matchStatus(tr, s)) n++;
    });
    return n;
}
function monthName(v) {
    var o = document.querySelector('#fMonth option[value="' + v + '"]');
    return o ? o.textContent : v;
}

// numbers + labels of the boxes follow the month menu
function updateSummary() {
    var sel = document.getElementById('fMonth').value;
    var monthScope = sel || CUR_MONTH;
    var note = document.getElementById('scopeNote');
    if (note) {
        note.textContent = sel
            ? 'Showing numbers for ' + monthName(sel) + '. Tap any box to see its detail below.'
            : 'Showing all days. Tap any box to see its detail below.';
    }
    document.querySelectorAll('#summaryGrid .clickable').forEach(function (box) {
        var scopeMonth = (box.dataset.scope === 'cur') ? monthScope : sel;
        box.querySelector('b').textContent = countRows(scopeMonth, box.dataset.status);
        var small = box.querySelector('small'), base = box.dataset.label;
        if (box.dataset.scope === 'cur') {
            small.textContent = sel ? (monthName(sel) + ' ' + base) : ('This Month ' + base);
        } else {
            small.textContent = sel ? (base + ' (' + monthName(sel) + ')') : base;
        }
    });
}

function applyFilters() {
    var m = overrideMonth || document.getElementById('fMonth').value;
    var s = document.getElementById('fStatus').value;
    var rows = document.querySelectorAll('#attBody tr');
    var n = 0;
    rows.forEach(function (tr) {
        var ok = (!m || tr.dataset.month === m) && matchStatus(tr, s);
        tr.style.display = ok ? '' : 'none';
        if (ok) { n++; tr.cells[0].textContent = n; }
    });
    var txt = 'Showing ' + n + ' of ' + rows.length + ' days';
    if (activeCard) txt = activeCard + ' - ' + txt;
    document.getElementById('rowCount').textContent = txt;
}

function clearCard() {
    overrideMonth = null;
    activeCard = null;
    document.querySelectorAll('#summaryGrid .clickable').forEach(function (b) { b.classList.remove('active'); });
}

document.getElementById('fMonth').addEventListener('change', function () { clearCard(); updateSummary(); applyFilters(); });
document.getElementById('fStatus').addEventListener('change', function () { clearCard(); applyFilters(); });

// tap a box -> the table below shows exactly those days
document.querySelectorAll('#summaryGrid .clickable').forEach(function (box) {
    box.addEventListener('click', function () {
        var sel = document.getElementById('fMonth').value;
        clearCard();
        box.classList.add('active');
        overrideMonth = (box.dataset.scope === 'cur') ? (sel || CUR_MONTH) : null;
        document.getElementById('fStatus').value = box.dataset.status;
        activeCard = box.querySelector('small').textContent;
        applyFilters();
        document.getElementById('attBody').closest('.card').scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
});

updateSummary();
applyFilters();

// ---- refresh from machine ----
document.getElementById('refreshBtn').addEventListener('click', function () {
    var btn = this, msg = document.getElementById('msg');
    btn.disabled = true;
    btn.textContent = 'Connecting to machine...';
    msg.textContent = '';

    var body = new URLSearchParams();
    body.set('refresh', '1');
    <?php if ($isAdmin): ?>body.set('id', <?php echo json_encode($id); ?>);<?php endif; ?>


    fetch(location.pathname, { method: 'POST', body: body })
        .then(function (r) { return r.json(); })
        .then(function (d) {
            msg.textContent = d.msg;
            if (d.ok) { setTimeout(function () { location.reload(); }, 800); }
            else { btn.disabled = false; btn.textContent = '🔄 Refresh from Machine'; }
        })
        .catch(function () {
            msg.textContent = 'Could not refresh. Please try again.';
            btn.disabled = false;
            btn.textContent = '🔄 Refresh from Machine';
        });
});
</script>

<script>
// ---- scroll animation for the NUMBER boxes only (the two date boxes are left out on purpose) ----
(function () {
    var boxes = document.querySelectorAll('#summaryGrid .box.clickable');
    if (!boxes.length || !('IntersectionObserver' in window) ||
        (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches)) { return; }

    // the number counts up from 0 to its value
    function countUp(b) {
        var end = parseInt(b.textContent, 10);
        if (isNaN(end) || end < 1) { return; }
        var last = '0', start = null, dur = 800;
        b.textContent = last;
        function step(ts) {
            if (start === null) { start = ts; }
            if (b.textContent !== last) { return; }          // the month menu changed the number meanwhile: leave it alone
            var p = Math.min((ts - start) / dur, 1);
            last = String(Math.round(end * (1 - Math.pow(1 - p, 3))));
            b.textContent = last;
            if (p < 1) { requestAnimationFrame(step); }
        }
        requestAnimationFrame(step);
    }

    boxes.forEach(function (box) { box.classList.add('sa-hide'); });
    var io = new IntersectionObserver(function (entries) {
        var i = 0;
        entries.forEach(function (en) {
            if (!en.isIntersecting) { return; }
            var box = en.target, delay = i++ * 0.08;          // boxes that appear together follow one after another
            io.unobserve(box);
            box.style.setProperty('--sa-delay', delay + 's');
            box.classList.remove('sa-hide');
            box.classList.add('sa-run');
            setTimeout(function () { countUp(box.querySelector('b')); }, delay * 1000);
            box.addEventListener('animationend', function () {
                box.classList.remove('sa-run');
                box.style.removeProperty('--sa-delay');
            }, { once: true });
        });
    }, { threshold: 0.2 });
    boxes.forEach(function (box) { io.observe(box); });
})();
</script>

<?php if ($isAdmin): ?>
<script>
// Computer: when a phone scans a card, open that employee's page automatically
(function () {
    var base = <?php echo isset($_GET['s']) ? (int)$_GET['s'] : (isset($_SESSION['adm_seq']) ? (int)$_SESSION['adm_seq'] : -1); ?>;
    function poll() {
        fetch('scan_events.php', { cache: 'no-store' })
            .then(function (r) { return r.json(); })
            .then(function (d) {
                if (base < 0) { base = d.seq; return; }
                if (d.seq > base && d.id) {
                    location.href = 'employee_status.php?id=' + encodeURIComponent(d.id) + '&s=' + d.seq;
                }
            })
            .catch(function () {});
    }
    poll();
    setInterval(poll, 1500);
})();
</script>
<?php endif; ?>
<?php
// Page khulte hi location save (admin ho ya employee / QR scan, dono par):
//  - employee / QR scan: card wale employee ke naam par
//  - admin dekh raha ho: admin ke apne naam par (kisi aur employee ke naam par nahi)
$AUTO_LOC_ID = $isAdmin ? (string)$_SESSION['device_user_id'] : $id;
include __DIR__ . '/capture_location.php';
?>
</body>
</html>
