<?php
session_start();
include 'db.php';
// Ensure only admins can access this page
if (!isset($_SESSION['device_user_id']) || $_SESSION['role'] !== 'admin') {
    header("Location: login.php");
    exit;
}


// Pagination settings
$allowedLimits = [100, 500, 1000];
$limit = isset($_GET['limit']) ? (int)$_GET['limit'] : 100;

if (!in_array($limit, $allowedLimits, true)) {
    $limit = 100;
}

$page = max(1, (int)($_GET['page'] ?? 1));
$offset = ($page - 1) * $limit;

// Device User ID filter
$device_user_id_filter = isset($_GET['device_user_id'])
    ? (int)$_GET['device_user_id'] : 0;

// Date filters
$startDate = $_GET['startDate'] ?? '';
$endDate   = $_GET['endDate'] ?? '';

// Build WHERE condition
$sql_where = " WHERE 1=1 ";
$params = [];
$types = "";

// User ID filter
if ($device_user_id_filter > 0) {
    $sql_where .= " AND a.device_user_id = ?";
    $params[] = $device_user_id_filter;
    $types .= "i";
}

// Date filter
if ($startDate !== '' || $endDate !== '') {

    $validStart = DateTime::createFromFormat('!Y-m-d', $startDate);
    $validEnd = DateTime::createFromFormat('!Y-m-d', $endDate);

    if (
        !$validStart ||
        !$validEnd ||
        $validStart->format('Y-m-d') !== $startDate ||
        $validEnd->format('Y-m-d') !== $endDate ||
        $startDate > $endDate
    ) {
        die("Invalid date range. Please select correct dates.");
    }

    $sql_where .= " AND a.date BETWEEN ? AND ?";

    $params[] = $startDate;
    $params[] = $endDate;
    $types .= "ss";
}

// Helper for dynamic prepared statement parameters
function bindDynamicParams($stmt, $types, &$params) {
    if (!empty($params)) {
        $bind = [$types];

        foreach ($params as $key => &$value) {
            $bind[] = &$value;
        }

        call_user_func_array([$stmt, 'bind_param'], $bind);
    }
}

// Count filtered records
$total_records_sql = "SELECT COUNT(*) AS total
                      FROM attendance a
                      $sql_where";

$countStmt = $conn->prepare($total_records_sql);

$countParams = $params;
bindDynamicParams($countStmt, $types, $countParams);

$countStmt->execute();

$total_records = $countStmt->get_result()
                           ->fetch_assoc()['total'];

$countStmt->close();

// Fetch filtered attendance records
$sql = "SELECT a.device_user_id,
               u.name,
               u.email,
               u.role,
               s.department,
               a.date,
               a.time
        FROM attendance a
        LEFT JOIN device_users u
            ON a.device_user_id = u.device_user_id
        LEFT JOIN users s
            ON s.device_user_id = u.device_user_id
        $sql_where
        ORDER BY a.date DESC, a.time DESC
        LIMIT ? OFFSET ?";

$fetchStmt = $conn->prepare($sql);

$fetchParams = $params;
$fetchParams[] = $limit;
$fetchParams[] = $offset;

$fetchTypes = $types . "ii";

bindDynamicParams($fetchStmt, $fetchTypes, $fetchParams);

$fetchStmt->execute();
$result = $fetchStmt->get_result();

$totalPages = (int)ceil($total_records / $limit);

// Text stored inside each QR code = the same data that is shown in the table row.
// A phone camera shows this text directly (no page / link is opened).
function rowQrText(array $row): string {
    $lines = [
        '--- MINES & MINERALS DEPARTMENT ---',
        'Biometric Online Attendance Detail',
        '',
        'Device User Id: ' . $row['device_user_id'],
        'Name: '           . (($row['name'] ?? '') !== '' ? $row['name'] : 'N/A'),
        'Branch: '         . (($row['department'] ?? '') !== '' ? $row['department'] : 'N/A'),
        'Email: '          . (($row['email'] ?? '') !== '' ? $row['email'] : 'N/A'),
        'Role: '           . (($row['role'] ?? '') !== '' ? ucfirst($row['role']) : 'N/A'),
        'Date: '           . $row['date'],
        'Time: '           . $row['time'],
    ];
    return implode("\n", $lines);
}

?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Manage Attendance | Mines & Minerals</title>

<script src="https://cdnjs.cloudflare.com/ajax/libs/html2pdf.js/0.10.1/html2pdf.bundle.min.js"></script>
<script>
function exportPDF() {

    renderAllQR();   // make sure all QR codes are generated before export

    var table = document.getElementById("attendanceTable");

    var options = {
        margin: 10,
        filename: 'Attendance_Report.pdf',

        image: {
            type: 'jpeg',
            quality: 1
        },

        html2canvas: {
            scale: 1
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
    <script src="https://code.jquery.com/jquery-3.6.0.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/html5-qrcode/2.3.8/html5-qrcode.min.js"></script>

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

        .box-attendance { background: linear-gradient(135deg, var(--copper-deep), var(--copper) 60%, #d08a4e); }
        .box-sync { background: linear-gradient(135deg, var(--malachite-deep), var(--malachite) 65%, #4fa78b); }
        .box-export { background: linear-gradient(135deg, var(--obsidian), var(--charcoal)); border: 1px solid rgba(224, 169, 59, 0.5); }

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
            align-items: center;
            gap: 10px;
        }

        .name-search { position: relative; }

        .filter-container input[type="text"],
        .filter-container input[type="date"],
        .filter-container select {
            padding: 0.5rem 1rem;
            border-radius: 999px;
            border: 1px solid var(--sand-dark);
            background: var(--sand);
            color: var(--obsidian);
            font-family: inherit;
        }

        .filter-container input[type="text"] { width: 220px; }
        .filter-container input[type="date"] { width: 175px; }

        .filter-container input:focus,
        .filter-container select:focus {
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
            transition: background 0.2s;
        }

        .btn-filter:hover {
            background: var(--copper-deep);
            color: #fff;
        }

        .per-page {
            display: flex;
            align-items: center;
            gap: 0.6rem;
            margin-left: auto;
            color: var(--charcoal);
            font-weight: 600;
        }

        .per-page label { margin: 0; }

        /* Name suggestions dropdown */
        #employeeSuggestions {
            position: absolute;
            top: 100%;
            left: 0;
            width: 100%;
            min-width: 220px;
            z-index: 20;
            margin-top: 6px;
            border-radius: 12px;
            overflow: hidden;
            box-shadow: 0 14px 30px rgba(34, 31, 28, 0.20);
        }

        #employeeSuggestions .list-group-item {
            border: 0;
            border-bottom: 1px solid var(--line);
            background: #fffdf9;
            color: var(--obsidian);
            cursor: pointer;
        }

        #employeeSuggestions .list-group-item:hover,
        #employeeSuggestions .suggestion-item:hover {
            background: #faf2e2;
            color: var(--copper-deep);
        }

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
        .table tbody td:nth-child(4),
        .table tbody td:nth-child(5) { font-variant-numeric: tabular-nums; }

        /* QR code cell */
        .qr-cell { text-align: center; }
        .qr-cell img { width: 120px; height: 120px; display: block; margin: 0 auto; cursor: zoom-in; background: #fff; padding: 4px; }
        .qr-overlay { position: fixed; inset: 0; background: rgba(34,31,28,.75); z-index: 2000; display: none; align-items: center; justify-content: center; padding: 1rem; }
        .qr-overlay.open { display: flex; }
        .qr-box { background: #fffdf9; border-radius: 16px; padding: 1.25rem; max-width: 560px; width: 100%; max-height: 92vh; overflow: auto; text-align: center; border-top: 5px solid var(--copper); }
        .qr-box img { width: 300px; max-width: 100%; background: #fff; padding: 8px; }
        .qr-box pre { text-align: left; background: var(--sand); border-radius: 10px; padding: .8rem 1rem; margin: 1rem 0; white-space: pre-wrap; font-family: inherit; font-size: .95rem; }
        #scanReader { width: 100%; min-height: 250px; }
        .table thead th.no-sort { cursor: default; }

        /* Pagination */
        .pagination-container {
            display: flex;
            justify-content: center;
            align-items: center;
            margin-top: 24px;
        }

        .pagination-container .pagination { margin-bottom: 0; gap: 6px; }

        .pagination-container .pagination .page-item { margin: 0; }

        .pagination-container .pagination .page-link {
            padding: 8px 14px;
            border-radius: 10px;
            border: 1px solid var(--sand-dark);
            background: #fffdf9;
            text-decoration: none;
            color: var(--charcoal);
            font-weight: 600;
            transition: background 0.2s, color 0.2s;
        }

        .pagination-container .pagination .page-item.active .page-link {
            background: linear-gradient(135deg, var(--copper), var(--gold));
            color: #fff;
            border-color: var(--copper);
        }

        .pagination-container .pagination .page-link:hover {
            background: var(--charcoal);
            color: var(--gold);
            border-color: var(--charcoal);
        }
    </style>
</head>
<body>

    <nav class="navbar navbar-expand-lg navbar-dark navbar-custom">
        <div class="container-fluid px-4">
            <a class="navbar-brand" href="admin_dashboard.php">
                <span class="brand-badge">⛏️</span>
                <span class="brand-text">Admin Dashboard<small>Mines &amp; Minerals Department</small></span>
            </a>
            <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navbarNav" aria-controls="navbarNav" aria-expanded="false" aria-label="Toggle navigation">
                <span class="navbar-toggler-icon"></span>
            </button>
            <div class="collapse navbar-collapse" id="navbarNav">
                <ul class="navbar-nav ms-auto align-items-lg-center">
                    <li class="nav-item"><a class="nav-link active" href="admin_dashboard.php">Home</a></li>
                    <li class="nav-item"><a href="logout.php" class="nav-link btn-logout">Logout</a></li>
                </ul>
            </div>
        </div>
    </nav>

    <div class="container py-5">
        <h2 class="page-title">Manage Attendance</h2>
        <p class="page-sub">Filter attendance by employee or date, sync from the device, and export the report.</p>

        <div class="row mb-4 g-4">
            <div class="col-md-4">
                <div class="dashboard-box box-attendance">
                    <h3>Total Attendance Records</h3>
                    <p class="big"><?php echo number_format((int)$total_records); ?> <small>Records</small></p>
                    <span class="dashboard-icon">📋</span>
                </div>
            </div>
            <div class="col-md-4">
                <div class="dashboard-box box-sync">
                    <h3>Sync Attendance</h3>
                    <button class="btn btn-box" id="syncAttendanceBtn">Sync from Device</button>
                    <span class="dashboard-icon">🔄</span>
                </div>
            </div>
            <div class="col-md-4">
                <div class="dashboard-box box-export">
                    <h3>Export to PDF</h3>
                    <button class="btn btn-box" onclick="exportPDF()">Export Displayed Data to PDF</button>
                    <span class="dashboard-icon">📄</span>
                </div>
            </div>
        </div>

        <div class="filter-card">
            <div class="filter-container">
                <div class="name-search">
                    <input type="text" id="searchName" placeholder="Search by Name" autocomplete="off">
                    <div id="employeeSuggestions" class="list-group"></div>
                </div>
                <button class="btn btn-filter" id="filterBtn">Apply Name Filter</button>

                <input type="date" id="startDate" value="<?php echo htmlspecialchars($startDate); ?>">
                <input type="date" id="endDate" value="<?php echo htmlspecialchars($endDate); ?>">

                <button class="btn btn-filter" id="filterBtnd">Apply Date Filter</button>

                <a class="btn btn-filter" href="emp_card_scanner.php" style="text-decoration:none">📷 Scan QR</a>

                <!-- items per page  starts here-->
                <div class="per-page">
                    <label for="itemsPerPage">Items per page:</label>
                    <select id="itemsPerPage" onchange="changeItemsPerPage(this.value)">
                        <option value="100" <?php echo ($limit == 100) ? 'selected' : ''; ?>>100</option>
                        <option value="500" <?php echo ($limit == 500) ? 'selected' : ''; ?>>500</option>
                        <option value="1000" <?php echo ($limit == 1000) ? 'selected' : ''; ?>>1000</option>
                    </select>
                </div>
                <!-- items per page end here  -->
            </div>
        </div>


        <div class="table-card">
            <div class="table-responsive">
                <table class="table table-hover" id="attendanceTable">
                    <thead>
                        <tr>
                            <th onclick="sortTable(0)">User ID ⬍</th>
                            <th onclick="sortTable(1)">Name ⬍</th>
                            <th onclick="sortTable(2)">Branch ⬍</th>
                            <th onclick="sortTable(3)">Date ⬍</th>
                            <th onclick="sortTable(4)">Time ⬍</th>
                            <th class="no-sort">QR Code</th>
                        </tr>
                    </thead><tbody>
                        <?php while ($row = $result->fetch_assoc()): ?>
                            <tr>
                                <td><?php echo htmlspecialchars($row['device_user_id']); ?></td>
                                <td><?php echo htmlspecialchars($row['name'] ?: 'N/A');?></td>
                                <td><?php echo htmlspecialchars($row['department'] ?: 'N/A'); ?></td>
                                <td><?php echo htmlspecialchars($row['date']); ?></td>
                                <td><?php echo htmlspecialchars($row['time']); ?></td>
                                <td class="qr-cell" data-qr="<?php echo htmlspecialchars(rowQrText($row), ENT_QUOTES, 'UTF-8'); ?>"></td>
                            </tr>
                        <?php endwhile; ?>
                    </tbody>
                </table>
            </div>
        </div>

        <div class="pagination-container">
            <nav aria-label="Page navigation">
                <ul class="pagination justify-content-center">

                <?php
$visiblePages = 5;

$halfVisible = floor($visiblePages / 2);

$startPage = max(1, $page - $halfVisible);

$endPage = min($totalPages, $startPage + $visiblePages - 1);

// Adjust starting page if near the end
$startPage = max(1, $endPage - $visiblePages + 1);
?>

<?php
$paginationParams = [
    'limit' => $limit,
    'device_user_id' => $device_user_id_filter,
    'startDate' => $startDate,
    'endDate' => $endDate
];
?>

<?php if ($page > 1): ?>
<li class="page-item">
    <a class="page-link"
       href="?<?php echo http_build_query(array_merge($paginationParams, ['page' => $page - 1])); ?>">
       Previous
    </a>
</li>
<?php endif; ?>

<?php for ($i = $startPage; $i <= $endPage; $i++): ?>
<li class="page-item <?php echo ($page == $i) ? 'active' : ''; ?>">
    <a class="page-link"
       href="?<?php echo http_build_query(array_merge($paginationParams, ['page' => $i])); ?>">
       <?php echo $i; ?>
    </a>
</li>
<?php endfor; ?>

<?php if ($page < $totalPages): ?>
<li class="page-item">
    <a class="page-link"
       href="?<?php echo http_build_query(array_merge($paginationParams, ['page' => $page + 1])); ?>">
       Next
    </a>
</li>
<?php endif; ?>

                </ul>
            </nav>
        </div>
    </div>

    <!-- QR enlarge + data -->
    <div class="qr-overlay" id="qrOverlay" onclick="if(event.target===this) closeQR()">
        <div class="qr-box">
            <img id="qrBigImg" alt="QR Code">
            <button class="btn btn-filter" type="button" onclick="closeQR()">Close</button>
        </div>
    </div>

    <!-- QR scanner -->
    <div class="qr-overlay" id="scanOverlay">
        <div class="qr-box">
            <h5 class="mb-3">Scan QR Code</h5>
            <div id="scanReader"></div>
            <pre id="scanResult"></pre>
            <a id="scanLink" class="btn btn-scan" style="display:none;text-decoration:none;margin-bottom:.6rem" target="_blank">Open Attendance Details</a>
            <button class="btn btn-filter" type="button" onclick="stopScanner(false)">Close</button>
        </div>
    </div>

    <script>
        $(document).ready(function () {
            $("#syncAttendanceBtn").click(function () {
                if (confirm("Are you sure you want to sync attendance from the device?")) {
                    $.ajax({
                        url: "sync_attendance.php",
                        type: "POST",
                        success: function (response) {
                            alert(response);
                            location.reload();
                        },
                        error: function () {
                            alert("Error syncing attendance. Please try again.");
                        }
                    });
                }
            });

$("#filterBtnd").click(function () {

    let startDate = $("#startDate").val();
    let endDate = $("#endDate").val();

    if (!startDate || !endDate) {
        alert("Please select both From Date and To Date.");
        return;
    }

    if (startDate > endDate) {
        alert("From Date cannot be greater than To Date.");
        return;
    }

    // Date filter works alone: keep only limit, remove name filter
    let params = new URLSearchParams();
    let currentLimit = new URLSearchParams(window.location.search).get("limit");
    if (currentLimit) params.set("limit", currentLimit);

    params.set("startDate", startDate);
    params.set("endDate", endDate);
    params.set("page", 1);

    window.location.href =
        "manage_attendance.php?" + params.toString();

});

            $("#searchName").keyup(function () {
                var query = $(this).val();
                if (query.length >= 2) {
                    $.post("search_employee.php", { query: query }, function(data) {
                        $("#employeeSuggestions").html(data).show();
                    });
                } else {
                    $("#employeeSuggestions").hide();
                }
            });

            $(document).on("click", ".suggestion-item", function () {
                var employeeName = $(this).text();
                var employeeId = $(this).data("id");
                $("#searchName").val(employeeName);
                $("#searchName").attr('data-id', employeeId);
                $("#employeeSuggestions").hide();
            });

            // Name filter works alone: dates are ignored
            $("#filterBtn").click(function () {
                let searchId = $("#searchName").attr('data-id');

                if (!searchId) {
                    alert("Please select an employee name from the suggestions.");
                    return;
                }

                let params = new URLSearchParams();
                let currentLimit = new URLSearchParams(window.location.search).get("limit");
                if (currentLimit) params.set("limit", currentLimit);
                params.set("device_user_id", searchId);

                window.location.href = "?" + params.toString();
            });

            // Typing a new name clears the previously selected id
            $("#searchName").on("input", function () {
                $(this).removeAttr("data-id");
            });
        });

        // ---------- Show QR + its data ----------
        function showQR(src) {
            document.getElementById('qrBigImg').src = src;
            document.getElementById('qrOverlay').classList.add('open');
        }
        function closeQR() { document.getElementById('qrOverlay').classList.remove('open'); }

        // ---------- Built-in QR scanner (camera) ----------
        let scanner = null;
        function openScanner() {
            document.getElementById('scanResult').textContent = '';
            document.getElementById('scanLink').style.display = 'none';
            document.getElementById('scanOverlay').classList.add('open');
            scanner = new Html5Qrcode('scanReader');
            scanner.start(
                { facingMode: 'environment' },
                { fps: 10, qrbox: 250 },
                function (decodedText) {
                    document.getElementById('scanResult').textContent = decodedText;
                    var link = document.getElementById('scanLink');
                    if (/^https?:\/\//i.test(decodedText)) { link.href = decodedText; link.style.display = 'inline-block'; }
                    else { link.style.display = 'none'; }
                    stopScanner(true);
                },
                function () {}
            ).catch(function (err) {
                document.getElementById('scanResult').textContent =
                    'Camera start nahi hua. Page HTTPS ya localhost par kholein aur camera permission dein.\n' + err;
            });
        }
        function stopScanner(keepOpen) {
            const done = function () {
                if (scanner) { try { scanner.clear(); } catch (e) {} scanner = null; }
                if (!keepOpen) document.getElementById('scanOverlay').classList.remove('open');
            };
            if (scanner) { scanner.stop().then(done).catch(done); } else { done(); }
        }

        // ---------- QR code generation ----------
        const qrCache = {};   // same person => same QR (generated only once)

        function makeQR(text) {
            if (qrCache[text]) return qrCache[text];

            const holder = document.createElement('div');
            try {
                new QRCode(holder, {
                    text: text,      // qrcodejs encodes UTF-8 itself
                    width: 400,
                    height: 400,
                    correctLevel: QRCode.CorrectLevel.M
                });
                const canvas = holder.querySelector('canvas');
                qrCache[text] = canvas ? canvas.toDataURL('image/png') : '';
            } catch (e) {
                console.error('QR error', e);
                qrCache[text] = '';
            }
            return qrCache[text];
        }

        function renderQR(cell) {
            if (cell.dataset.done) return;
            const text = cell.dataset.qr;
            if (!text) { cell.textContent = 'N/A'; cell.dataset.done = 1; return; }

            const src = makeQR(text);
            if (src) {
                const img = document.createElement('img');
                img.src = src;
                img.alt = 'QR Code';
                img.title = 'Click to enlarge';
                img.onclick = function () { showQR(src); };
                cell.appendChild(img);
            } else {
                cell.textContent = 'Too large';
            }
            cell.dataset.done = 1;
        }

        function renderAllQR() {
            document.querySelectorAll('td.qr-cell').forEach(renderQR);
        }

        document.addEventListener('DOMContentLoaded', function () {
            const cells = document.querySelectorAll('td.qr-cell');
            if ('IntersectionObserver' in window) {
                const obs = new IntersectionObserver(function (entries) {
                    entries.forEach(function (en) {
                        if (en.isIntersecting) { renderQR(en.target); obs.unobserve(en.target); }
                    });
                }, { rootMargin: '300px' });
                cells.forEach(function (c) { obs.observe(c); });
            } else {
                renderAllQR();
            }
        });

        function sortTable(column) {
            let table = document.getElementById("attendanceTable");
            let rows = Array.from(table.rows).slice(1);
            let ascending = table.dataset.sortDir !== "asc";

            rows.sort((a, b) => a.cells[column].innerText.localeCompare(b.cells[column].innerText));
            if (!ascending) rows.reverse();

            table.dataset.sortDir = ascending ? "asc" : "desc";
            rows.forEach(row => table.appendChild(row));
        }

        function changeItemsPerPage(limit) {
            // keep only the filter that is currently applied
            let params = new URLSearchParams(window.location.search);
            params.set("limit", limit);
            params.set("page", 1);

            window.location.href = "?" + params.toString();
        }
    </script>

</body>
</html>
