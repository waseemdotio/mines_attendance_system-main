<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Daily Attendance Report | Mines & Minerals</title>

<script src="https://cdnjs.cloudflare.com/ajax/libs/html2pdf.js/0.10.1/html2pdf.bundle.min.js"></script>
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

/* Shared page width for everything we render */
.page-head, .toolbar, .stat-row, .section-title, .table-card, .mail-row, .notice {
    width: calc(100% - 2rem);
    max-width: 1140px;
    margin-left: auto;
    margin-right: auto;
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

/* Page heading */
.page-head { margin-top: 2.5rem; margin-bottom: 1.5rem; }

.page-title {
    margin: 0 0 0.25rem;
    font-weight: 800;
    font-size: 2rem;
    padding-left: 0.9rem;
    border-left: 6px solid var(--copper);
}

.page-sub { margin: 0 0 0 1.15rem; color: var(--stone); }

/* Export button */
.toolbar { margin-bottom: 1.5rem; }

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
    box-shadow: 0 8px 18px rgba(224, 169, 59, 0.35);
    transition: transform 0.2s, background 0.2s, color 0.2s;
}

.pdf-btn:hover {
    background: var(--obsidian);
    color: var(--gold);
    transform: translateY(-2px);
}

/* Stat boxes */
.stat-row {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
    gap: 1.5rem;
    margin-bottom: 2rem;
}

.dashboard-box {
    position: relative;
    overflow: hidden;
    border-radius: 18px;
    padding: 1.5rem;
    color: #fff;
    min-height: 140px;
    box-shadow: 0 14px 28px rgba(34, 31, 28, 0.22);
    transition: transform 0.25s ease, box-shadow 0.25s ease;
}

.dashboard-box:hover {
    transform: translateY(-4px);
    box-shadow: 0 20px 36px rgba(34, 31, 28, 0.30);
}

/* faceted crystal corner */
.dashboard-box::after {
    content: "";
    position: absolute;
    right: -30px;
    top: -30px;
    width: 130px;
    height: 130px;
    background: rgba(255, 255, 255, 0.13);
    transform: rotate(45deg);
    border-radius: 18px;
}

.dashboard-box h3 { font-size: 0.95rem; font-weight: 600; opacity: 0.92; margin: 0 0 0.4rem; }
.dashboard-box .big { font-size: 2.6rem; font-weight: 800; line-height: 1.1; margin: 0; }
.dashboard-icon { position: absolute; right: 1.25rem; bottom: 1rem; font-size: 2rem; z-index: 1; }

.box-absent { background: linear-gradient(135deg, var(--rust-deep), var(--rust) 65%, #d1694a); }
.box-leave { background: linear-gradient(135deg, var(--copper-deep), var(--copper) 55%, var(--gold)); }
.box-total { background: linear-gradient(135deg, var(--obsidian), var(--charcoal)); border: 1px solid rgba(224, 169, 59, 0.5); }
.box-total .big { color: var(--gold); }

/* Section heading */
.section-title {
    font-size: 1.35rem;
    font-weight: 700;
    margin-top: 0;
    margin-bottom: 1rem;
    padding-left: 0.8rem;
    border-left: 5px solid var(--gold);
}

/* Table card */
.table-card {
    background: #fffdf9;
    border: 1px solid var(--line);
    border-top: 5px solid var(--copper);
    border-radius: 18px;
    box-shadow: 0 14px 30px rgba(34, 31, 28, 0.10);
    padding: 1.25rem;
    overflow-x: auto;
}

/* Table (selectors target the table itself so the PDF export keeps the look) */
#attendanceTable {
    width: 100%;
    border-collapse: collapse;
    font-family: 'Plus Jakarta Sans', 'Segoe UI', Arial, sans-serif;
    color: var(--obsidian);
    text-align: center;
}

#attendanceTable thead th {
    background: var(--charcoal);
    color: var(--gold);
    padding: 14px 12px;
    font-size: 13px;
    font-weight: 700;
    white-space: nowrap;
    border: 0;
}

#attendanceTable thead th:first-child { border-radius: 12px 0 0 12px; }
#attendanceTable thead th:last-child { border-radius: 0 12px 12px 0; }

#attendanceTable tbody td {
    padding: 12px;
    font-size: 14px;
    border: 0;
    border-bottom: 1px solid #f1e9d9;
}

#attendanceTable tbody tr:nth-child(even) { background: #fbf5e9; }
#attendanceTable tbody tr:hover { background: #faf2e2; }
#attendanceTable tbody tr:last-child td { border-bottom: 0; }
#attendanceTable tbody td:first-child { color: var(--stone); font-weight: 600; }
#attendanceTable tbody td:nth-child(2) { font-weight: 700; color: var(--copper-deep); }
#attendanceTable tbody td:nth-child(3) { font-weight: 600; }

.badge-status {
    display: inline-block;
    padding: 0.35rem 0.85rem;
    border-radius: 999px;
    font-weight: 600;
    font-size: 0.78rem;
    white-space: nowrap;
}

.status-absent { background: #f8dfd7; color: #983520; }
.status-leave { background: #fbecc8; color: #8a5d0a; }

/* Send email link */
.mail-row { margin-top: 1.5rem; }

.btn-mail {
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

.btn-mail:hover { background: var(--malachite-deep); color: #fff; transform: translateY(-2px); text-decoration: none; }
.btn-mail:visited { color: #fff; }
.btn-mail:focus { outline: 2px solid var(--gold); outline-offset: 3px; }

/* Messages */
.notice {
    background: #fffdf9;
    border: 1px solid var(--line);
    border-left: 5px solid var(--malachite);
    border-radius: 12px;
    padding: 1rem 1.25rem;
    font-weight: 600;
    color: var(--charcoal);
}

.notice-error { border-left-color: var(--rust); color: #983520; }

@media (max-width: 768px) {
    #attendanceTable { min-width: 620px; }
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

    <div class="page-head">
        <h1 class="page-title">Daily Attendance Report</h1>
        <p class="page-sub"><?php echo date('l, d F Y'); ?></p>
    </div>

    <div class="toolbar">
        <button onclick="exportPDF()" class="pdf-btn">
            Export Displayed Data to PDF
        </button>
    </div>

<?php
// Include necessary libraries and files
include('ZKLib.php');
include('db.php'); // Include the database connection
require_once 'vendor/autoload.php'; // Include PhpWord library

use PhpOffice\PhpWord\PhpWord;
use PhpOffice\PhpWord\IOFactory;

// Initialize the ZKTeco device
$zk = new ZKLib('192.168.1.250'); // Your Device IP
$ret = $zk->connect();

if ($ret) {
    $zk->disableDevice();

    // Fetch all users from the database and store by normalized user ID
    $usersQuery = "SELECT userid, name, designation, posting FROM users1";
    $usersResult = mysqli_query($conn, $usersQuery);

    // Normalize IDs to avoid mismatches caused by numeric/string IDs or leading zeros.
    $normalizeUserId = function ($id) {
        $id = trim((string)$id);
        if ($id !== '' && ctype_digit($id)) {
            $id = ltrim($id, '0');
            return $id === '' ? '0' : $id;
        }
        return $id;
    };

    $users = [];
    if ($usersResult && mysqli_num_rows($usersResult) > 0) {
        while ($row = mysqli_fetch_assoc($usersResult)) {
            $key = $normalizeUserId($row['userid']);
            $users[$key] = [
                'userid' => $row['userid'],
                'name' => $row['name'],
                'designation' => $row['designation'],
                'posting' => $row['posting']
            ];
        }
    }

    // Read device attendance and collect today's present IDs only.
    $attendance = $zk->getAttendance();
    $today = date("Y-m-d");
    $presentUsersLookup = [];
    if (is_array($attendance)) {
        foreach ($attendance as $attItem) {
            if (!empty($attItem['timestamp']) && date("Y-m-d", strtotime($attItem['timestamp'])) === $today) {
                $presentUsersLookup[$normalizeUserId($attItem['id'])] = true;
            }
        }
    }

    // Only Headquarters (including yesterday's Present/Absence) are attendance-tracked.
    // Leave statuses are preserved and displayed in the bottom table.
    $eligibleUsers = [];
    $filteredAbsentUsers = [];
    $leaveUsers = [];
    $leaveStatuses = ['on leave', 'leave', 'approved leave', 'leave approved'];
    $eligibleStatuses = ['headquarter', 'head quarter', 'present', 'absence'];

    foreach ($users as $normalizedID => $userData) {
        $originalPosting = strtolower(trim((string)$userData['posting']));
        if (strpos($originalPosting, 'leave') !== false || in_array($originalPosting, $leaveStatuses, true)) {
            $leaveUsers[$normalizedID] = $userData;
            continue;
        }
        if (in_array($originalPosting, $eligibleStatuses, true)) {
            $eligibleUsers[$normalizedID] = $userData;
            if (!isset($presentUsersLookup[$normalizedID])) {
                $filteredAbsentUsers[$normalizedID] = $userData;
            }
        }
    }

    // Update only eligible employees: present if today's device record exists, otherwise absence.
    $updatePosting = mysqli_prepare($conn, "UPDATE users1 SET posting = ? WHERE userid = ?");
    if ($updatePosting) {
        foreach ($eligibleUsers as $normalizedID => $userData) {
            $status = isset($presentUsersLookup[$normalizedID]) ? 'Present' : 'Absence';
            $dbUserID = $userData['userid'];
            mysqli_stmt_bind_param($updatePosting, 'ss', $status, $dbUserID);
            mysqli_stmt_execute($updatePosting);
            $users[$normalizedID]['posting'] = $status;
        }
        mysqli_stmt_close($updatePosting);
    } else {
        echo "<p class='notice notice-error'>Database status update failed: " . htmlspecialchars(mysqli_error($conn)) . "</p>";
    }

    // Combined bottom list: ONLY today's absent eligible staff and employees on leave.
    $bottomTableUsers = [];
    foreach ($filteredAbsentUsers as $normalizedID => $userData) {
        $bottomTableUsers[$normalizedID] = [
            'userid' => $userData['userid'], 'name' => $userData['name'],
            'designation' => $userData['designation'], 'status' => 'Absence'
        ];
    }
    foreach ($leaveUsers as $normalizedID => $userData) {
        $bottomTableUsers[$normalizedID] = [
            'userid' => $userData['userid'], 'name' => $userData['name'],
            'designation' => $userData['designation'], 'status' => $userData['posting']
        ];
    }

    // Display the combined Absence + Leave list.
    if (!empty($bottomTableUsers)) {
        // Summary counts for the cards (display only).
        $reportAbsentCount = 0;
        $reportLeaveCount = 0;
        foreach ($bottomTableUsers as $summaryUser) {
            if (stripos((string)$summaryUser['status'], 'leave') !== false) { $reportLeaveCount++; } else { $reportAbsentCount++; }
        }
        echo "<div class='stat-row'>";
        echo "<div class='dashboard-box box-absent'><h3>Absent Today</h3><p class='big'>{$reportAbsentCount}</p><span class='dashboard-icon'>🚫</span></div>";
        echo "<div class='dashboard-box box-leave'><h3>On Leave</h3><p class='big'>{$reportLeaveCount}</p><span class='dashboard-icon'>📅</span></div>";
        echo "<div class='dashboard-box box-total'><h3>Total Listed</h3><p class='big'>" . count($bottomTableUsers) . "</p><span class='dashboard-icon'>📋</span></div>";
        echo "</div>";

        echo "<h2 class='section-title'>Absent and Leave Users for Today</h2>";
        echo "<div class='table-card'>";
        echo "<table id='attendanceTable'>";
        echo "<thead><tr><th>Serial No</th><th>User ID</th><th>Name</th><th>Designation</th><th>Status</th></tr></thead><tbody>";
        $serialNo = 1;
        foreach ($bottomTableUsers as $userData) {
            echo "<tr><td>{$serialNo}</td>";
            echo "<td>" . htmlspecialchars((string)$userData['userid']) . "</td>";
            echo "<td>" . htmlspecialchars((string)$userData['name']) . "</td>";
            echo "<td>" . htmlspecialchars((string)$userData['designation']) . "</td>";
            $badgeClass = (stripos((string)$userData['status'], 'leave') !== false) ? 'status-leave' : 'status-absent';
            echo "<td><span class='badge-status {$badgeClass}'>" . htmlspecialchars((string)$userData['status']) . "</span></td></tr>";
            $serialNo++;
        }
        echo "</tbody></table></div>";
        echo "<div class='mail-row'><a class='btn-mail' href=\"maila.php\" target=\"_blank\">Send Email</a></div>";
    } else {
        echo "<p class='notice'>No absent or leave users for today.</p>";
    }

    // Enable the device and disconnect
    $zk->enableDevice();
    $zk->disconnect();

    
    $phpWord = new PhpWord();
    $section = $phpWord->addSection();
    
    // Add paragraph style for centered text
    $phpWord->addParagraphStyle(
        'centered',
        array('alignment' => \PhpOffice\PhpWord\SimpleType\TextAlignment::CENTER)
    );
    
    // Add title for Present List (centered)
    $section->addText('Present Employees for Today', null, 'centered');
    
    // Add Present List table with reduced borders, margins, and cell size
    $tableStyle = [
        'borderSize' => 6,
        'borderColor' => '000000',
        'cellMargin' => 10, // Reduced margin
        'cellSpacing' => 0  // No spacing between cells
    ];
    
    // Cell style for compact table with reduced padding and centered content
    $cellStyle = [
        'valign' => 'center',
        'alignment' => \PhpOffice\PhpWord\SimpleType\Jc::CENTER,
        'width' => 800 // Adjust width for compact size
    ];
    
    // Font style for compact size and line spacing
    $fontStyle = [
        'size' => 11,  // Smaller font size
        'name' => 'TimesNewRoman'
    ];
    
    // Paragraph style to remove space above/below text
    $paragraphStyle = [
        'spaceBefore' => 0,
        'spaceAfter' => 0,
        'lineHeight' => 1.0 // Compact line height
    ];
    
    // Apply the table style
    $phpWord->addTableStyle('PresentTable', $tableStyle);
    $presentTable = $section->addTable('PresentTable');
    
    // Add header row
    $presentTable->addRow();
    $presentTable->addCell(null, $cellStyle)->addText('Serial No', $fontStyle, $paragraphStyle);
    $presentTable->addCell(null, $cellStyle)->addText('ID', $fontStyle, $paragraphStyle);
    $presentTable->addCell(null, $cellStyle)->addText('Name', $fontStyle, $paragraphStyle);
    $presentTable->addCell(null, $cellStyle)->addText('Designation', $fontStyle, $paragraphStyle);
    $presentTable->addCell(null, $cellStyle)->addText('Date', $fontStyle, $paragraphStyle);
    $presentTable->addCell(null, $cellStyle)->addText('Time', $fontStyle, $paragraphStyle);
    $presentTable->addCell(null, $cellStyle)->addText('Type', $fontStyle, $paragraphStyle);
    
    // Loop through present users and add them to the table
    $serialNo = 1;
    foreach ($attendance as $attItem) {
        $userId = $attItem['id'];
        $normalizedAttendanceID = $normalizeUserId($userId);
        $userName = isset($users[$normalizedAttendanceID]['name']) ? $users[$normalizedAttendanceID]['name'] : 'Unknown';
        $userDesignation = isset($users[$normalizedAttendanceID]['designation']) ? $users[$normalizedAttendanceID]['designation'] : 'Unknown';
        $attDate = date("Y-m-d", strtotime($attItem['timestamp']));
    
        if ($attDate == $today) {
            $presentTable->addRow();
            $presentTable->addCell(null, $cellStyle)->addText($serialNo++, $fontStyle, $paragraphStyle);
            $presentTable->addCell(null, $cellStyle)->addText($userId, $fontStyle, $paragraphStyle);
            $presentTable->addCell(null, $cellStyle)->addText($userName, $fontStyle, $paragraphStyle);
            $presentTable->addCell(null, $cellStyle)->addText($userDesignation, $fontStyle, $paragraphStyle);
            $presentTable->addCell(null, $cellStyle)->addText(date("d-m-Y", strtotime($attItem['timestamp'])), $fontStyle, $paragraphStyle);
            $presentTable->addCell(null, $cellStyle)->addText(date("H:i:s", strtotime($attItem['timestamp'])), $fontStyle, $paragraphStyle);
            $presentTable->addCell(null, $cellStyle)->addText(ZK\Util::getAttType($attItem['type']), $fontStyle, $paragraphStyle);
        }
    }
    
    // Add title for Absent List (centered)
    $section->addText('Absent Employees for Today', null, 'centered');
    
    // Add Absent List table with the same compact style
    $phpWord->addTableStyle('AbsentTable', $tableStyle);
    $absentTable = $section->addTable('AbsentTable');
    
    // Add header row
    $absentTable->addRow();
    $absentTable->addCell(null, $cellStyle)->addText('Serial No', $fontStyle, $paragraphStyle);
    $absentTable->addCell(null, $cellStyle)->addText('User ID', $fontStyle, $paragraphStyle);
    $absentTable->addCell(null, $cellStyle)->addText('Name', $fontStyle, $paragraphStyle);
    $absentTable->addCell(null, $cellStyle)->addText('Designation', $fontStyle, $paragraphStyle);
    $absentTable->addCell(null, $cellStyle)->addText('Status', $fontStyle, $paragraphStyle);
    
    // Add the same combined Absence + Leave list to the Word report.
    $serialNo = 1;
    foreach ($bottomTableUsers as $userData) {
        $absentTable->addRow();
        $absentTable->addCell(null, $cellStyle)->addText($serialNo++, $fontStyle, $paragraphStyle);
        $absentTable->addCell(null, $cellStyle)->addText((string)$userData['userid'], $fontStyle, $paragraphStyle);
        $absentTable->addCell(null, $cellStyle)->addText((string)$userData['name'], $fontStyle, $paragraphStyle);
        $absentTable->addCell(null, $cellStyle)->addText((string)$userData['designation'], $fontStyle, $paragraphStyle);
        $absentTable->addCell(null, $cellStyle)->addText((string)$userData['status'], $fontStyle, $paragraphStyle);
    }
    
    // Save Word document
    $docName = 'attendance_report.docx';
    $objWriter = IOFactory::createWriter($phpWord, 'Word2007');
    $objWriter->save($docName);
    
    exit;
    



} else {
    echo "<p class='notice notice-error'>Could not connect to the device.</p>";
}
?>
