<?php
if (session_status() !== PHP_SESSION_ACTIVE) { session_start(); }
include_once 'db.php';
require_once __DIR__ . '/qr_token.php';   // encrypted address + site address helpers (shared with login.php)
include_once 'qr_config.php';

// Admin (logged in on the computer) OR a phone that scanned the QR (AES-encrypted address, any mobile)
$isAdmin      = (isset($_SESSION['device_user_id']) && ($_SESSION['role'] ?? '') === 'admin');
$qrCanEncrypt = function_exists('openssl_encrypt') && function_exists('openssl_decrypt');
$qrIncoming   = isset($_GET['q']) ? (string)$_GET['q'] : '';
$tokenOk      = $qrCanEncrypt && $qrIncoming !== '' && qrx_decrypt($qrIncoming) === 'daily';

// Phone opened the page -> after the page is finished, the computer page reloads itself
$logPhoneScan = (!$isAdmin && $tokenOk && $_SERVER['REQUEST_METHOD'] === 'GET');

// The address of this page is shown ENCRYPTED (like the login page) and the same address is stored inside the QR code.
// Opened by its real name (new_daily.php) -> one redirect to the encrypted address.
$pageUrl = '';
if ($qrCanEncrypt) {
    $qrDailyToken = qrx_encrypt('daily');
    if ($qrDailyToken !== null) {
        $qrReqPath = (string)parse_url((string)$_SERVER['REQUEST_URI'], PHP_URL_PATH);
        if ($_SERVER['REQUEST_METHOD'] === 'GET' && stripos($qrReqPath, 'new_daily.php') !== false) {
            qrx_redirect_to($qrDailyToken);
            exit;
        }
        $pageUrl = qrx_page_url($qrDailyToken);
    }
}
$badUrl = ($pageUrl === '') || preg_match('#^https?://(localhost|127\.|\[?::1)#i', $pageUrl);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>MinesandMineralsLMS</title>

<script src="https://cdnjs.cloudflare.com/ajax/libs/html2pdf.js/0.10.1/html2pdf.bundle.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script>
<script>
function exportPDF() {

    var table = document.getElementById("attendanceTable");

    var options = {
        margin: 10,
        filename: 'Attendance_Report.pdf',

        image: {
            type: 'jpeg',
            quality: 1
        },

        html2canvas: {
            scale: 2
        },

        jsPDF: {
            unit: 'mm',
            format: 'a4',
            orientation: 'landscape'
        }
    };

    html2pdf().set(options).from(table).save();
}
</script>

<link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style>
:root {
    --obsidian: #221f1c;
    --charcoal: #34302b;
    --copper: #b5703a;
    --copper-deep: #8c4f22;
    --gold: #e0a93b;
    --malachite: #2f8068;
    --malachite-deep: #1f5c4a;
    --rust: #b4492d;
    --rust-deep: #8e3420;
    --sand: #f4eee3;
    --sand-dark: #e7dcc8;
    --stone: #7a7166;
    --line: #e8dfcd;
}

* { box-sizing: border-box; }

body {
    margin: 0;
    padding-bottom: 3rem;
    font-family: 'Plus Jakarta Sans', sans-serif;
    color: var(--obsidian);
    min-height: 100vh;
    /* Layered rock strata look */
    background:
        radial-gradient(900px 420px at 100% 0%, rgba(224, 169, 59, 0.20), transparent 60%),
        radial-gradient(800px 420px at 0% 100%, rgba(47, 128, 104, 0.14), transparent 60%),
        repeating-linear-gradient(172deg,
            rgba(181, 112, 58, 0.045) 0px,
            rgba(181, 112, 58, 0.045) 38px,
            rgba(122, 113, 102, 0.035) 38px,
            rgba(122, 113, 102, 0.035) 90px,
            rgba(224, 169, 59, 0.04) 90px,
            rgba(224, 169, 59, 0.04) 118px),
        var(--sand);
    background-attachment: fixed;
}

/* Navbar */
.navbar-custom {
    background: linear-gradient(100deg, var(--obsidian) 0%, var(--charcoal) 100%);
    border-bottom: 4px solid var(--gold);
    box-shadow: 0 8px 22px rgba(34, 31, 28, 0.35);
    padding: 0.85rem 1.5rem;
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 0.5rem;
}

.navbar-custom .brand {
    display: flex;
    align-items: center;
    gap: 0.6rem;
    color: #fff;
    font-weight: 800;
    text-decoration: none;
    font-size: 1.1rem;
}

.brand-badge {
    width: 38px;
    height: 38px;
    border-radius: 10px;
    background: linear-gradient(135deg, var(--gold), var(--copper));
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 1.2rem;
}

.brand-text small {
    display: block;
    font-size: 0.68rem;
    font-weight: 500;
    color: var(--gold);
    letter-spacing: 0.4px;
    line-height: 1;
    margin-top: 2px;
}

.nav-links { display: flex; align-items: center; gap: 0.4rem; }

.nav-links a {
    color: rgba(255, 255, 255, 0.78);
    font-weight: 500;
    font-size: 0.95rem;
    border-radius: 999px;
    padding: 0.45rem 1rem;
    text-decoration: none;
    transition: background 0.2s, color 0.2s;
}

.nav-links a:hover,
.nav-links a.active {
    color: var(--gold);
    background: rgba(224, 169, 59, 0.14);
    text-decoration: none;
}

.nav-links a.btn-logout { background: var(--rust); color: #fff; font-weight: 600; }
.nav-links a.btn-logout:hover { background: var(--rust-deep); color: #fff; }

/* Page wrapper */
.page {
    width: calc(100% - 2rem);
    max-width: 1140px;
    margin: 0 auto;
}

.page > hr { display: none; }

/* Page heading */
.page-head { margin: 2.5rem 0 1.5rem; display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }

/* QR code of this page */
.qr-card { background: #fffdf9; border: 1px solid var(--line); border-top: 4px solid var(--copper); border-radius: 14px; padding: 0.8rem 1rem; text-align: center; box-shadow: 0 10px 22px rgba(34, 31, 28, 0.12); }
.qr-card #pageQr { display: inline-block; line-height: 0; padding: 6px; background: #fff; border-radius: 8px; }
.qr-card small { display: block; margin-top: 0.4rem; color: var(--stone); font-weight: 600; max-width: 190px; }
.qr-card small.warn { color: #983520; }

.page-title {
    margin: 0 0 0.25rem;
    font-weight: 800;
    font-size: 2rem;
    padding-left: 0.9rem;
    border-left: 6px solid var(--copper);
}

.page-sub {
    margin: 0 0 0 1.15rem;
    color: var(--stone);
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.75rem;
}

.count-chip {
    background: #fbecc8;
    color: #8a5d0a;
    border-radius: 999px;
    padding: 0.25rem 0.85rem;
    font-weight: 600;
    font-size: 0.82rem;
}

/* Send Email link (the page outputs it as a direct child of .page) */
.page > p {
    display: inline-block;
    margin: 0 0.75rem 1.25rem 0;
    vertical-align: middle;
}

.page > p a {
    display: inline-block;
    background: var(--malachite);
    color: #fff;
    padding: 0.7rem 1.6rem;
    border-radius: 999px;
    font-weight: 700;
    font-size: 0.95rem;
    text-decoration: none;
    transition: background 0.2s, transform 0.2s;
}

.page > p a:hover { background: var(--malachite-deep); color: #fff; transform: translateY(-2px); text-decoration: none; }
.page > p a:visited { color: #fff; }
.page > p a:focus { outline: 2px solid var(--gold); outline-offset: 3px; }

/* Export button */
.pdf-btn {
    background: linear-gradient(135deg, var(--gold), #f0bb52);
    color: var(--obsidian);
    border: 0;
    padding: 0.7rem 1.5rem;
    border-radius: 999px;
    font-family: inherit;
    font-weight: 700;
    font-size: 0.95rem;
    cursor: pointer;
    margin: 0 0 1.25rem;
    vertical-align: middle;
    box-shadow: 0 8px 18px rgba(224, 169, 59, 0.35);
    transition: transform 0.2s, background 0.2s, color 0.2s;
}

.pdf-btn:hover {
    background: var(--obsidian);
    color: var(--gold);
    transform: translateY(-2px);
}

/* Attendance table (selectors start with the table id so the PDF export keeps the look) */
#attendanceTable {
    width: 100%;
    border: 1px solid var(--line);
    border-collapse: separate;
    border-spacing: 0;
    border-radius: 18px;
    overflow: hidden;
    background: #fffdf9;
    box-shadow: 0 14px 30px rgba(34, 31, 28, 0.12);
    font-family: 'Plus Jakarta Sans', 'Segoe UI', Arial, sans-serif;
    color: var(--obsidian);
    text-align: center;
}

/* Title row: "Today's Attendance" */
#attendanceTable tr:first-child th {
    background: linear-gradient(100deg, var(--copper-deep), var(--copper) 60%, var(--gold));
    color: #fff;
    padding: 16px 12px;
    font-size: 17px;
    font-weight: 800;
    border: 0;
    text-align: left;
    padding-left: 22px;
}

/* Column headings */
#attendanceTable tr:nth-child(2) th {
    background: var(--charcoal);
    color: var(--gold);
    padding: 13px 12px;
    font-size: 13px;
    font-weight: 700;
    white-space: nowrap;
    border: 0;
    border-bottom: 3px solid var(--gold);
}

/* Data rows */
#attendanceTable tr:nth-child(n+3) td {
    padding: 12px;
    font-size: 14px;
    border: 0;
    border-bottom: 1px solid #f1e9d9;
}

#attendanceTable tr:nth-child(n+3):nth-child(even) { background: #fbf5e9; }
#attendanceTable tr:nth-child(n+3):hover { background: #faf2e2; }
#attendanceTable tr:last-child td { border-bottom: 0; }
#attendanceTable tr:nth-child(n+3) td:first-child { color: var(--stone); font-weight: 600; }
#attendanceTable tr:nth-child(n+3) td:nth-child(2) { color: var(--copper-deep); font-weight: 700; }
#attendanceTable tr:nth-child(n+3) td:nth-child(3) { font-weight: 600; }
#attendanceTable td[colspan] { color: var(--stone); font-weight: 600; padding: 28px 12px; }

/* Message shown when there is no table (device not reachable) */
.notice {
    background: #fffdf9;
    border: 1px solid var(--line);
    border-left: 5px solid var(--rust);
    border-radius: 12px;
    padding: 1rem 1.25rem;
    font-weight: 600;
    color: #983520;
}

/* Status column */
#attendanceTable .st-badge { display: inline-block; padding: 3px 12px; border-radius: 999px; font-size: 12px; font-weight: 700; }
#attendanceTable .st-p { background: #d8efe7; color: #1f5c4a; }
#attendanceTable .st-a { background: #f8dfd7; color: #983520; }
#attendanceTable .st-l { background: #2f8068; color: #fff; }
#attendanceTable .st-late { background: #f5c518; color: #5c4300; }
#attendanceTable .st-h { background: #fbefd0; color: #7a5200; }
#attendanceTable .st-note { margin-top: 4px; font-size: 12px; color: var(--stone); font-weight: 500; text-align: left; max-width: 280px; }
#attendanceTable .st-a { background: #c0392b; color: #fff; }
#attendanceTable .st-ok { background: #1f5c4a; color: #fff; margin-left: 4px; }
#attendanceTable .st-thumb { display: block; margin-top: 6px; }
#attendanceTable .st-thumb img { width: 70px; height: 70px; object-fit: cover; border-radius: 8px; border: 2px solid var(--malachite); background: #fff; }
#attendanceTable tr.row-absent td { background: #f8d0c8; }
#attendanceTable tr.row-leave td { background: #cfeadf; }
#attendanceTable tr.row-late td { background: #fff3b0; }
#attendanceTable tr.row-holiday td { background: #fdf6e1; }

/* Mobile par (QR scan wala user): Admin Dashboard, Home aur Logout hide. Computer par show. */
@media (max-width: 767.98px) {
    .navbar-custom { display: none !important; }
}

@media (max-width: 768px) {
    .page { overflow-x: auto; padding-bottom: 1rem; }
    #attendanceTable { min-width: 760px; }
    .page-title { font-size: 1.6rem; }
}
</style>

</head>

<body>

    <nav class="navbar-custom">
        <a class="brand" href="admin_dashboard.php">
            <span class="brand-badge">⛏️</span>
            <span class="brand-text">Admin Dashboard<small>Mines &amp; Minerals Department</small></span>
        </a>
        <div class="nav-links">
            <a class="active" href="admin_dashboard.php">Home</a>
            <a class="btn-logout" href="logout.php">Logout</a>
        </div>
    </nav>

    <div class="page">

    <div class="page-head">
      <div>
        <h1 class="page-title">Daily Attendance</h1>
        <p class="page-sub">
            <span><?php echo date('l, d F Y'); ?></span>
            <span class="count-chip">Punch records: <strong id="recordCount">-</strong></span>
            <span class="count-chip" style="background:#e7dcc8;color:#34302b">Total Employees: <strong id="cTotal">-</strong></span>
            <span class="count-chip" style="background:#d8efe7;color:#1f5c4a">Present: <strong id="cPresent">-</strong></span>
            <span class="count-chip" style="background:#fff3b0;color:#5c4300">Late (after 9:30): <strong id="cLate">-</strong></span>
            <span class="count-chip" style="background:#f8d0c8;color:#983520">Absent: <strong id="cAbsent">-</strong></span>
            <span class="count-chip" style="background:#cfeadf;color:#1f5c4a">On Leave: <strong id="cLeave">-</strong></span>
        </p>
      </div>
    <?php if ($isAdmin): ?>
    <div class="qr-card">
        <div id="pageQr"></div>
        <?php if ($badUrl): ?>
            <small class="warn">Phone cannot open this address. Set QR_BASE_URL in qr_config.php</small>
        <?php else: ?>
            <small>Scan with phone to open this page</small>
        <?php endif; ?>
    </div>
    <?php endif; ?>
    </div>

<?php
    $enableGetDeviceInfo = true;
    $enableGetUsers = true;
    $enableGetData = true;

    include('ZKLib.php');
    include_once('db.php'); // Include the database connection

    $zk = new ZKLib('192.168.1.250'); // Your Device IP

    $ret = $zk->connect();
    if ($ret) {
        $zk->disableDevice();
        ?>
        <hr/>
        <?php if ($enableGetUsers === true) { 
            // Fetch all users from the database and store them in an associative array
            $usersQuery = "SELECT userid, name, designation FROM users1"; // Fetch name and designation
            $usersResult = mysqli_query($conn, $usersQuery);

            $users = [];
            if ($usersResult && mysqli_num_rows($usersResult) > 0) {
                while ($row = mysqli_fetch_assoc($usersResult)) {
                    // Store the user data by userid
                    $users[$row['userid']] = [
                        'name' => $row['name'],
                        'designation' => $row['designation']
                    ];
                }
            }
        ?>
        <?php } ?>
        <?php if ($enableGetData === true) { ?>
            <table border="1" cellpadding="5" cellspacing="2" class="table-container" id= "attendanceTable">
                <tr>
                    <th colspan="9">Today's Attendance</th>
                </tr>
                <tr>
                    <th>Serial No</th>
                    <th>ID</th>
                    <th>Name</th>
                    <th>Designation</th> <!-- Replace "State" with "Designation" -->
                     <th>State</th>
                    <th>Date</th>
                    <th>Time</th>
                    <th>Type</th>
                    <th>Status</th>
                </tr>
                <!-- Data attendance start -->
                <?php
                   $attendance = $zk->getAttendance();
                   $today = date("Y-m-d"); // Get today's date
                   
                   $presentIds = [];
                   $lateLimit  = '09:30:00';   // punch after this time = Late
                   $firstPunch = [];            // earliest punch of today per user
                   foreach ($attendance as $a0) {
                       if (date('Y-m-d', strtotime($a0['timestamp'])) == $today) {
                           $t0 = date('H:i:s', strtotime($a0['timestamp']));
                           $k0 = (string)$a0['id'];
                           if (!isset($firstPunch[$k0]) || $t0 < $firstPunch[$k0]) $firstPunch[$k0] = $t0;
                       }
                   }
                   if (count($attendance) > 0) {
                       $serialNo = 1; // Initialize serial number
                   
                       foreach ($attendance as $attItem) {
                           $attDate = date("Y-m-d", strtotime($attItem['timestamp'])); // Extract date from timestamp
                           if ($attDate == $today) {
                               $userId = $attItem['id'];
                               $presentIds[(string)$userId] = true;
                               // Fetch name and designation from the users array
                               $userName = isset($users[$userId]['name']) ? $users[$userId]['name'] : 'Unknown';
                               $userDesignation = isset($users[$userId]['designation']) ? $users[$userId]['designation'] : 'Unknown';
                               $isLate = isset($firstPunch[(string)$userId]) && $firstPunch[(string)$userId] > $lateLimit;
                               ?>
                               <tr class="<?php echo $isLate ? 'row-late' : 'row-present'; ?>">
                                   <td><?php echo($serialNo++); ?></td> <!-- Serial number column -->
                                   <td><?php echo($userId); ?></td>
                                   <td><?php echo($userName); ?></td> <!-- Display name from users table -->
                                   <td><?php echo($userDesignation); ?></td> <!-- Display designation from users table -->
                                    <td><?php echo(ZK\Util::getAttState($attItem['state'])); ?></td>
                                   <td><?php echo(date("d-m-Y", strtotime($attItem['timestamp']))); ?></td>
                                   <td><?php echo(date("H:i:s", strtotime($attItem['timestamp']))); ?></td>
                                   <td><?php echo(ZK\Util::getAttType($attItem['type'])); ?></td>
                                   <td><?php echo $isLate ? '<span class="st-badge st-late">Late</span>' : '<span class="st-badge st-p">Present</span>'; ?></td>
                               </tr>
                               
                               <?php
                           }
                       }
                         echo "<p><a href=\"mailp.php\" target=\"_blank\">Send Email</a></p>";
                     
                   } else {
                       echo "<tr><td colspan='9'>No punch recorded yet today.</td></tr>";
                   }
                ?>

                   <?php
                   // ---- Employees without a punch today: Leave / Holiday / Absent ----
                   $serialNo     = isset($serialNo) ? $serialNo : 1;
                   $todayYmd     = date('Y-m-d');
                   $todayHoliday = qr_holiday_reason($todayYmd, qr_load_holidays($conn));

                   // approved leaves (leaves_record) that cover today
                   $leaveToday = [];
                   try {
                       $lq = $conn->prepare("SELECT * FROM leaves_record WHERE status = 'approved' AND start_date <= ? AND end_date >= ?");
                       $lq->bind_param('ss', $todayYmd, $todayYmd);
                       $lq->execute();
                       $lr = $lq->get_result();
                       while ($l = $lr->fetch_assoc()) {
                           $leaveToday[(string)$l['device_user_id']] = $l;
                       }
                       $lq->close();
                   } catch (Throwable $e) {
                       $leaveToday = [];
                   }

                   $leavePicDir = 'uploads/';   // folder where leave pictures are saved (change if different, '' if full path is stored)
                   $leaveRows = $holidayRows = $absentRows = [];
                   foreach ($users as $uid => $u) {
                       if (isset($presentIds[(string)$uid])) continue;   // punched today = Present
                       if ($todayHoliday !== null)                $holidayRows[$uid] = $u;
                       elseif (isset($leaveToday[(string)$uid]))  $leaveRows[$uid]   = $u;
                       else                                       $absentRows[$uid]  = $u;
                   }

                   $printOther = function ($uid, $u, $cls, $cell) use (&$serialNo, $todayYmd) {
                       echo '<tr class="' . $cls . '">';
                       echo '<td>' . ($serialNo++) . '</td>';
                       echo '<td>' . htmlspecialchars($uid) . '</td>';
                       echo '<td>' . htmlspecialchars($u['name'] ?? 'Unknown') . '</td>';
                       echo '<td>' . htmlspecialchars($u['designation'] ?? 'Unknown') . '</td>';
                       echo '<td>--</td>';
                       echo '<td>' . date('d-m-Y', strtotime($todayYmd)) . '</td>';
                       echo '<td>--</td>';
                       echo '<td>--</td>';
                       echo '<td>' . $cell . '</td>';
                       echo '</tr>';
                   };

                   foreach ($leaveRows as $uid => $u) {
                       $l = $leaveToday[(string)$uid];
                       $range = ($l['start_date'] === $l['end_date']) ? $l['start_date'] : $l['start_date'] . ' to ' . $l['end_date'];
                       $desc  = trim((string)$l['description']) !== '' ? $l['description'] : 'No description';
                       // picture / attachment of the leave (column name is auto-detected)
                       $picHtml = '';
                       foreach (['proof_image','picture','image','photo','attachment','proof','file','document','pic','img'] as $col) {
                           if (!empty($l[$col])) {
                               $src = (preg_match('#^(https?:)?//|^/#i', $l[$col])) ? $l[$col] : $leavePicDir . $l[$col];
                               $srcEsc = htmlspecialchars($src);
                               $picHtml = '<a class="st-thumb" href="' . $srcEsc . '" target="_blank"><img src="' . $srcEsc . '" alt="Leave picture"></a>';
                               break;
                           }
                       }
                       $cell  = '<span class="st-badge st-l">Leave</span>'
                              . '<span class="st-badge st-ok">Approved</span>'
                              . '<div class="st-note">' . htmlspecialchars($desc) . '<br>(' . htmlspecialchars($range) . ')</div>'
                              . $picHtml;
                       $printOther($uid, $u, 'row-leave', $cell);
                   }
                   foreach ($holidayRows as $uid => $u) {
                       $cell = '<span class="st-badge st-h">Holiday</span>'
                             . '<div class="st-note">' . htmlspecialchars($todayHoliday) . '</div>';
                       $printOther($uid, $u, 'row-holiday', $cell);
                   }
                   foreach ($absentRows as $uid => $u) {
                       $printOther($uid, $u, 'row-absent', '<span class="st-badge st-a">Absent</span>');
                   }
                ?>
                   <button onclick="exportPDF()" class="pdf-btn">
    Export Displayed Data to PDF
</button>
                <!-- Data attendance end -->
            </table>
        <?php } ?>
        <?php
        $zk->enableDevice();
        $zk->disconnect();
    }
?>



    </div>

    <script>
    (function () {
        var table = document.getElementById('attendanceTable');
        var chip = document.getElementById('recordCount');
        if (!table) {
            if (chip) { chip.textContent = '0'; }
            var note = document.createElement('div');
            note.className = 'notice';
            note.textContent = 'No attendance data to show. The device could not be reached.';
            document.querySelector('.page').appendChild(note);
            return;
        }
        var punches = table.querySelectorAll('tr.row-present, tr.row-late');
        var ids = {}, lateIds = {};
        punches.forEach(function (r) {
            var id = r.cells[1].textContent.trim();
            ids[id] = true;
            if (r.classList.contains('row-late')) { lateIds[id] = true; }
        });
        if (chip) { chip.textContent = punches.length; }
        var set = function (id, v) { var e = document.getElementById(id); if (e) e.textContent = v; };
        var nPresent = Object.keys(ids).length;
        var nAbsent  = table.querySelectorAll('tr.row-absent').length;
        var nLeave   = table.querySelectorAll('tr.row-leave').length;
        var nHoliday = table.querySelectorAll('tr.row-holiday').length;
        set('cPresent', nPresent);
        set('cLate', Object.keys(lateIds).length);
        set('cAbsent', nAbsent);
        set('cLeave', nLeave);
        set('cTotal', nPresent + nAbsent + nLeave + nHoliday);
    })();
    </script>

<?php if ($isAdmin): ?>
<script>
// QR code of this page (phone camera opens the page)
new QRCode(document.getElementById('pageQr'), {
    text: <?php echo json_encode($pageUrl); ?>,
    width: 180,
    height: 180,
    correctLevel: QRCode.CorrectLevel.M
});

// Computer: when a phone opens this page by scanning the QR, reload automatically
(function () {
    var base = -1;
    function poll() {
        fetch('scan_events.php', { cache: 'no-store' })
            .then(function (r) { return r.json(); })
            .then(function (d) {
                if (base < 0) { base = d.seq; return; }
                if (d.seq > base) {
                    base = d.seq;
                    if (d.id === 'daily') { location.reload(); }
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
// Remember the phone scan AFTER the page is finished (the device allows one connection at a time),
// so the computer's reload does not clash with the phone's device connection.
if ($logPhoneScan) { qr_log_scan('daily'); }
?>
<?php
// Page khulte hi location save: admin ho to admin ke naam par, QR se phone par khule to "QR Scan - Today's Attendance" ke naam par
$AUTO_LOC_ID    = $isAdmin ? (string)$_SESSION['device_user_id'] : '';
$AUTO_LOC_LABEL = $isAdmin ? '' : "QR Scan - Today's Attendance";
include __DIR__ . '/capture_location.php';
?>
</body>
</html>
