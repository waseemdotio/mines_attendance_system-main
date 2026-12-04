<?php
session_start();
include 'db.php';

if (!isset($_SESSION['device_user_id'])) {
    header("Location: login.php");
    exit;
}

function h($v) { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }

$device_user_id = $_SESSION['device_user_id'];

$filter_month = isset($_GET['month']) ? $_GET['month'] : '';
$start_date = isset($_GET['start_date']) ? $_GET['start_date'] : '';
$end_date = isset($_GET['end_date']) ? $_GET['end_date'] : '';

if (!empty($filter_month)) {
    $first_day = date('Y-m-01', strtotime($filter_month));
    $last_day = date('Y-m-t', strtotime($filter_month));
} elseif (!empty($start_date) && !empty($end_date)) {
    $first_day = $start_date;
    $last_day = $end_date;
} else {
    $first_day = date('Y-m-01');
    $last_day = date('Y-m-t');
}

// Fetch occasional leave dates
$occasional_leaves_dates = [];
$query_occasional_leaves = "SELECT start_date, end_date FROM occasional_leaves WHERE (start_date BETWEEN ? AND ? OR end_date BETWEEN ? AND ? OR (start_date <= ? AND end_date >= ?))";
$stmt_occasional_leaves = mysqli_prepare($conn, $query_occasional_leaves);
mysqli_stmt_bind_param($stmt_occasional_leaves, "ssssss", $first_day, $last_day, $first_day, $last_day, $first_day, $last_day);
mysqli_stmt_execute($stmt_occasional_leaves);
$result_occasional_leaves = mysqli_stmt_get_result($stmt_occasional_leaves);

while ($row_occasional_leave = mysqli_fetch_assoc($result_occasional_leaves)) {
    $start = strtotime($row_occasional_leave['start_date']);
    $end = strtotime($row_occasional_leave['end_date']);
    for ($i = $start; $i <= $end; $i = strtotime('+1 day', $i)) {
        $occasional_leaves_dates[] = date('Y-m-d', $i);
    }
}
mysqli_stmt_close($stmt_occasional_leaves);

// Fetch approved leave dates for the employee
$approved_leave_dates = [];
$query_approved_leaves = "SELECT start_date, end_date FROM leaves_record WHERE device_user_id = ? AND status = 'approved' AND (start_date BETWEEN ? AND ? OR end_date BETWEEN ? AND ? OR (start_date <= ? AND end_date >= ?))";
$stmt_approved_leaves = mysqli_prepare($conn, $query_approved_leaves);
mysqli_stmt_bind_param($stmt_approved_leaves, "sssssss", $device_user_id, $first_day, $last_day, $first_day, $last_day, $first_day, $last_day);
mysqli_stmt_execute($stmt_approved_leaves);
$result_approved_leaves = mysqli_stmt_get_result($stmt_approved_leaves);

while ($row_approved_leave = mysqli_fetch_assoc($result_approved_leaves)) {
    $start = strtotime($row_approved_leave['start_date']);
    $end = strtotime($row_approved_leave['end_date']);
    for ($i = $start; $i <= $end; $i = strtotime('+1 day', $i)) {
        $approved_leave_dates[] = date('Y-m-d', $i);
    }
}
mysqli_stmt_close($stmt_approved_leaves);


function getWorkingDays($startDate, $endDate, $occasionalLeaves) {
    $workingDays = [];
    $currentDate = strtotime($startDate);
    $endDate = strtotime($endDate);
    $today = strtotime(date('Y-m-d'));

    while ($currentDate <= $endDate) {
        if ($currentDate > $today) {
            break;
        }
        $dayOfWeek = date('N', $currentDate);
        $current_date_formatted = date('Y-m-d', $currentDate);
        if ($dayOfWeek < 6 && !in_array($current_date_formatted, $occasionalLeaves)) {
            $workingDays[] = date('Y-m-d', $currentDate);
        }
        $currentDate = strtotime('+1 day', $currentDate);
    }
    return $workingDays;
}

$working_days_array = getWorkingDays($first_day, $last_day, $occasional_leaves_dates);
$total_days = count($working_days_array);

// Attendance of the employee (date + time in one query, no query per table row)
$query_present = "SELECT date, time FROM attendance WHERE device_user_id = ? AND date BETWEEN ? AND ?";
$stmt_present = mysqli_prepare($conn, $query_present);
mysqli_stmt_bind_param($stmt_present, "sss", $device_user_id, $first_day, $last_day);
mysqli_stmt_execute($stmt_present);
$result_present = mysqli_stmt_get_result($stmt_present);
$present_dates = [];
$present_times = [];
while ($row_present = mysqli_fetch_assoc($result_present)) {
    $present_dates[] = $row_present['date'];
    if (!isset($present_times[$row_present['date']])) {
        $present_times[$row_present['date']] = $row_present['time'];
    }
}
mysqli_stmt_close($stmt_present);
$total_present = count($present_dates);


$query = "SELECT SUM(DATEDIFF(end_date, start_date) + 1) AS total_leave FROM leaves_record WHERE device_user_id = ? AND status = 'approved' AND (start_date BETWEEN ? AND ? OR end_date BETWEEN ? AND ?)";
$stmt = mysqli_prepare($conn, $query);
mysqli_stmt_bind_param($stmt, "sssss", $device_user_id, $first_day, $last_day, $first_day, $last_day);
mysqli_stmt_execute($stmt);
$result = mysqli_stmt_get_result($stmt);
$total_leave_data = mysqli_fetch_assoc($result);
$total_leave = $total_leave_data['total_leave'] ?? 0;
mysqli_stmt_close($stmt);

$total_absent = max(0, $total_days - ($total_present + $total_leave));
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Check Attendance | Mines & Minerals</title>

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
            orientation: 'portrait'
        }
    };

    html2pdf().set(options).from(table).save();
}
</script>

    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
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

        body {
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
            padding: 0.85rem 0;
        }

        .navbar-custom .navbar-brand {
            font-weight: 800;
            color: #fff;
            display: flex;
            align-items: center;
            gap: 0.6rem;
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

        .navbar-custom .nav-link {
            color: rgba(255, 255, 255, 0.78);
            font-weight: 500;
            border-radius: 999px;
            padding: 0.45rem 1rem;
            transition: background 0.2s, color 0.2s;
        }

        .navbar-custom .nav-link:hover,
        .navbar-custom .nav-link.active {
            color: var(--gold);
            background: rgba(224, 169, 59, 0.14);
        }

        .navbar-custom .btn-logout {
            background: var(--rust);
            color: #fff;
            font-weight: 600;
            margin-left: 0.5rem;
        }

        .navbar-custom .btn-logout:hover {
            background: var(--rust-deep);
            color: #fff;
        }

        /* Page heading */
        .page-title {
            font-weight: 800;
            font-size: 2rem;
            color: var(--obsidian);
            margin-bottom: 0.25rem;
            padding-left: 0.9rem;
            border-left: 6px solid var(--copper);
        }

        .page-sub {
            color: var(--stone);
            margin: 0 0 2rem 1.15rem;
        }

        /* Stat boxes */
        .dashboard-box {
            position: relative;
            overflow: hidden;
            border-radius: 18px;
            padding: 1.5rem;
            color: #fff;
            min-height: 150px;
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

        .dashboard-box h3 {
            font-size: 0.95rem;
            font-weight: 600;
            opacity: 0.92;
            margin-bottom: 0.4rem;
        }

        .dashboard-box .big {
            font-size: 2.6rem;
            font-weight: 800;
            line-height: 1.1;
            margin: 0;
        }

        .dashboard-box .big small {
            font-size: 1rem;
            font-weight: 600;
            opacity: 0.85;
        }

        .dashboard-icon {
            position: absolute;
            right: 1.25rem;
            bottom: 1rem;
            font-size: 2rem;
            z-index: 1;
        }

        .box-present { background: linear-gradient(135deg, var(--malachite-deep), var(--malachite) 65%, #4fa78b); }
        .box-leave   { background: linear-gradient(135deg, var(--copper-deep), var(--copper) 60%, #d08a4e); }
        .box-absent  { background: linear-gradient(135deg, var(--rust-deep), var(--rust) 65%, #d36a4d); }
        .box-export  { background: linear-gradient(135deg, var(--obsidian), var(--charcoal)); border: 1px solid rgba(224, 169, 59, 0.5); }

        .btn-box {
            background: var(--gold);
            color: var(--obsidian);
            font-weight: 700;
            border: 0;
            border-radius: 999px;
            padding: 0.55rem 1.2rem;
            position: relative;
            z-index: 1;
            margin-top: 0.4rem;
            transition: transform 0.2s, background 0.2s;
        }

        .btn-box:hover {
            background: #f0bb52;
            color: var(--obsidian);
            transform: scale(1.05);
        }

        /* Cards */
        .table-card,
        .filter-card {
            background: #fffdf9;
            border: 1px solid var(--line);
            border-radius: 18px;
            box-shadow: 0 14px 30px rgba(34, 31, 28, 0.10);
            padding: 1.5rem;
        }

        .table-card { border-top: 5px solid var(--copper); }
        .filter-card { border-left: 5px solid var(--gold); margin-bottom: 1.5rem; }

        /* Filters */
        .filter-container {
            display: flex;
            flex-wrap: wrap;
            align-items: flex-end;
            gap: 12px;
        }

        .fgroup { display: flex; flex-direction: column; gap: 4px; }
        .fgroup label { font-size: 0.78rem; font-weight: 700; color: var(--stone); padding-left: 0.5rem; }

        .filter-container input[type="month"],
        .filter-container input[type="date"] {
            padding: 0.5rem 1rem;
            border-radius: 999px;
            border: 1px solid var(--sand-dark);
            background: var(--sand);
            color: var(--obsidian);
            font-family: inherit;
            width: 190px;
        }

        .filter-container input:focus {
            outline: none;
            border-color: var(--copper);
            box-shadow: 0 0 0 0.2rem rgba(181, 112, 58, 0.22);
            background: #fff;
        }

        .btn-filter {
            background: var(--copper);
            color: #fff;
            border: 0;
            border-radius: 999px;
            padding: 0.5rem 1.2rem;
            font-weight: 600;
            text-decoration: none;
            transition: background 0.2s;
        }

        .btn-filter:hover {
            background: var(--copper-deep);
            color: #fff;
        }

        .btn-clear { background: var(--charcoal); }
        .btn-clear:hover { background: var(--obsidian); }

        /* Table */
        .table {
            --bs-table-bg: transparent;
            --bs-table-hover-bg: #faf2e2;
            margin-bottom: 0;
        }

        .table thead th {
            background: var(--charcoal);
            color: var(--gold);
            font-weight: 700;
            font-size: 0.85rem;
            border-bottom: 0;
            padding: 0.9rem 1rem;
            white-space: nowrap;
            cursor: pointer;
            user-select: none;
            transition: background 0.2s;
        }

        .table thead th:hover { background: var(--obsidian); }
        .table thead th:first-child { border-radius: 12px 0 0 12px; }
        .table thead th:last-child { border-radius: 0 12px 12px 0; }

        .table tbody td {
            padding: 0.8rem 1rem;
            vertical-align: middle;
            border-bottom: 1px solid #f1e9d9;
            color: var(--obsidian);
        }

        .table tbody tr:last-child td { border-bottom: 0; }
        .table tbody td:first-child { font-weight: 700; color: var(--copper-deep); }
        .table tbody td:nth-child(2) { font-variant-numeric: tabular-nums; }

        .table tbody tr.absent-row > td { background: #fbe4dc !important; color: var(--rust-deep); font-weight: 600; }
        .table tbody tr.leave-row > td  { background: #fbf0d0 !important; color: var(--copper-deep); font-weight: 600; }

        .no-data { text-align: center; color: var(--stone); padding: 1.5rem 0 0.5rem; }
    </style>
</head>
<body>

    <nav class="navbar navbar-expand-lg navbar-dark navbar-custom">
        <div class="container-fluid px-4">
            <a class="navbar-brand" href="employee_dashboard.php">
                <span class="brand-badge">⛏️</span>
                <span class="brand-text">Employee Dashboard<small>Mines &amp; Minerals Department</small></span>
            </a>
            <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navbarNav" aria-controls="navbarNav" aria-expanded="false" aria-label="Toggle navigation">
                <span class="navbar-toggler-icon"></span>
            </button>
            <div class="collapse navbar-collapse" id="navbarNav">
                <ul class="navbar-nav ms-auto align-items-lg-center">
                    <li class="nav-item"><a class="nav-link" href="employee_dashboard.php">Home</a></li>
                    <li class="nav-item"><a href="logout.php" class="nav-link btn-logout">Logout</a></li>
                </ul>
            </div>
        </div>
    </nav>

    <div class="container py-5">
        <h2 class="page-title">Attendance Summary</h2>
        <p class="page-sub">Your attendance from <?= h(date('d M Y', strtotime($first_day))) ?> to <?= h(date('d M Y', strtotime($last_day))) ?>. Filter by month or dates and export the report.</p>

        <div class="row mb-4 g-4">
            <div class="col-md-6 col-lg-3">
                <div class="dashboard-box box-present">
                    <h3>Present</h3>
                    <p class="big"><?= (int)$total_present ?> <small>Days</small></p>
                    <span class="dashboard-icon">✅</span>
                </div>
            </div>
            <div class="col-md-6 col-lg-3">
                <div class="dashboard-box box-leave">
                    <h3>Leave</h3>
                    <p class="big"><?= (int)$total_leave ?> <small>Days</small></p>
                    <span class="dashboard-icon">🏖️</span>
                </div>
            </div>
            <div class="col-md-6 col-lg-3">
                <div class="dashboard-box box-absent">
                    <h3>Absent</h3>
                    <p class="big"><?= (int)$total_absent ?> <small>Days</small></p>
                    <span class="dashboard-icon">❌</span>
                </div>
            </div>
            <div class="col-md-6 col-lg-3">
                <div class="dashboard-box box-export">
                    <h3>Export to PDF</h3>
                    <button class="btn btn-box" type="button" onclick="exportPDF()">Export Displayed Data to PDF</button>
                    <span class="dashboard-icon">📄</span>
                </div>
            </div>
        </div>

        <div class="filter-card">
            <form method="GET" class="filter-container">
                <div class="fgroup">
                    <label for="month">Filter by Month</label>
                    <input type="month" id="month" name="month" value="<?= h($filter_month) ?>">
                </div>
                <div class="fgroup">
                    <label for="start_date">Start Date</label>
                    <input type="date" id="start_date" name="start_date" value="<?= h($start_date) ?>">
                </div>
                <div class="fgroup">
                    <label for="end_date">End Date</label>
                    <input type="date" id="end_date" name="end_date" value="<?= h($end_date) ?>">
                </div>
                <button type="submit" class="btn btn-filter">Search</button>
                <a class="btn btn-filter btn-clear" href="check_attendance.php">Clear</a>
            </form>
        </div>

        <div class="table-card">
            <div class="table-responsive">
                <table class="table table-hover text-center" id="attendanceTable">
                    <thead>
                        <tr>
                            <th onclick="sortTable(0)">Date ⬍</th>
                            <th onclick="sortTable(1)">Time ⬍</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php
                        foreach ($working_days_array as $working_day):
                            $is_present = isset($present_times[$working_day]);
                            $is_leave = in_array($working_day, $approved_leave_dates); // Check if it's a leave day
                            $row_class = '';

                            if ($is_present) {
                                $attendance_time = $present_times[$working_day] ?? 'N/A';
                            } elseif ($is_leave) { // If not present, check if it's leave
                                $attendance_time = 'Leave';
                                $row_class = 'leave-row';
                            } else {
                                $attendance_time = 'Absent';
                                $row_class = 'absent-row';
                            }
                            ?>
                            <tr class="<?= $row_class ?>">
                                <td><?= h($working_day) ?></td>
                                <td><?= h($attendance_time) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
            <?php if (empty($working_days_array)): ?>
                <p class="no-data">No working days found for the selected period.</p>
            <?php endif; ?>
        </div>
    </div>

    <script>
        function sortTable(column) {
            let table = document.getElementById("attendanceTable");
            let body = table.tBodies[0];
            let rows = Array.from(body.rows);
            let ascending = table.dataset.sortDir !== "asc";

            rows.sort((a, b) => a.cells[column].innerText.localeCompare(b.cells[column].innerText));
            if (!ascending) rows.reverse();

            table.dataset.sortDir = ascending ? "asc" : "desc";
            rows.forEach(row => body.appendChild(row));
        }
    </script>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
