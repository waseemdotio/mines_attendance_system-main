<?php
if (session_status() !== PHP_SESSION_ACTIVE) { session_start(); }
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
include_once 'db.php';
require_once __DIR__ . '/qr_token.php'; // encrypted address + site address helpers (shared with login.php)

// QR access: the QR code holds an AES-ENCRYPTED address of this page (no readable key inside it).
// Whoever opens that address - on any mobile - gets in without login.
// To cancel all old QR codes at once, delete qr_secret.php (a new secret is created automatically).
$qrCanEncrypt = function_exists('openssl_encrypt') && function_exists('openssl_decrypt');
$qrIncoming   = isset($_GET['q']) ? (string)$_GET['q'] : '';
if ($qrCanEncrypt && $qrIncoming !== '' && qrx_decrypt($qrIncoming) === 'leaves') {
    $_SESSION['qr_access'] = true;
}

$isAdmin  = isset($_SESSION['device_user_id']) && ($_SESSION['role'] ?? '') === 'admin';
$qrAccess = !empty($_SESSION['qr_access']);

if (!$isAdmin && !$qrAccess) {
    header("Location: login.php");
    exit;
}

// The address of this page is shown encrypted (like the login page).
// Opened by its real name (leaves_record.php) -> one redirect to the encrypted address.
$qrLeavesUrl = '';
if ($qrCanEncrypt) {
    $qrLeavesToken = qrx_encrypt('leaves');
    if ($qrLeavesToken !== null) {
        $qrReqPath = (string)parse_url((string)$_SERVER['REQUEST_URI'], PHP_URL_PATH);
        if ($_SERVER['REQUEST_METHOD'] === 'GET' && stripos($qrReqPath, 'leaves_record.php') !== false) {
            qrx_redirect_to($qrLeavesToken);
            exit;
        }
        $qrLeavesUrl = qrx_page_url($qrLeavesToken);   // goes into the QR code
    }
}

// AJAX employee name search (is page ke andar, taake QR/mobile access par bhi chale).
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['employee_query'])) {
    header('Content-Type: application/json; charset=utf-8');
    $q = trim((string)$_POST['employee_query']);
    $list = [];
    if ($q !== '') {
        $like = '%' . $q . '%';
        $stmt = $conn->prepare("SELECT device_user_id, name FROM users WHERE name LIKE ? ORDER BY name LIMIT 10");
        $stmt->bind_param('s', $like);
        $stmt->execute();
        $list = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
        $stmt->close();
    }
    echo json_encode($list);
    exit;
}

// Update posting in users1 using its userid column.
function syncPosting(mysqli $conn, int $device_user_id, string $status): void {
    $status = strtolower(trim($status));
    if ($status === 'approved') $posting = 'Leave';
    elseif ($status === 'rejected' || $status === 'reject') $posting = 'Absence';
    elseif ($status === 'completed') $posting = 'Present';
    else return; // Pending: leave posting unchanged.

    $stmt = $conn->prepare("UPDATE users1 SET posting = ? WHERE userid = ?");
    $stmt->bind_param('si', $posting, $device_user_id);
    $stmt->execute();
    if ($stmt->affected_rows === 0) {
        // A zero affected-row count may mean the value already matched; verify row exists.
        $check = $conn->prepare("SELECT userid FROM users1 WHERE userid = ? LIMIT 1");
        $check->bind_param('i', $device_user_id);
        $check->execute();
        $exists = $check->get_result()->fetch_assoc();
        $check->close();
        if (!$exists) throw new Exception('Employee ID not found in users1 (userid).');
    }
    $stmt->close();
}

// Automatically complete approved leaves whose end date has passed.
// This runs whenever the admin opens this page (or sends a status AJAX request).
try {
    $conn->begin_transaction();
    $expiredStmt = $conn->prepare("SELECT id, device_user_id FROM leaves_record WHERE status = 'approved' AND end_date < CURDATE() FOR UPDATE");
    $expiredStmt->execute();
    $expiredRows = $expiredStmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $expiredStmt->close();

    if (!empty($expiredRows)) {
        $completeStmt = $conn->prepare("UPDATE leaves_record SET status = 'completed' WHERE id = ? AND status = 'approved'");
        foreach ($expiredRows as $expired) {
            $leaveId = (int)$expired['id'];
            $employeeId = (int)$expired['device_user_id'];
            $completeStmt->bind_param('i', $leaveId);
            $completeStmt->execute();
            // Set posting to Present after the leave is marked completed.
            syncPosting($conn, $employeeId, 'completed');
        }
        $completeStmt->close();
    }
    $conn->commit();
} catch (Throwable $expiryError) {
    try { $conn->rollback(); } catch (Throwable $ignore) {}
    error_log('Automatic leave completion error: ' . $expiryError->getMessage());
}

// AJAX delete: remove the leave record and set users1 posting to Head Quarter.
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'delete' && isset($_POST['id'])) {
    header('Content-Type: application/json; charset=utf-8');
    $leave_id = filter_var($_POST['id'], FILTER_VALIDATE_INT);
    if (!$leave_id) {
        echo json_encode(['status'=>'error','message'=>'Invalid leave ID.']); exit;
    }
    try {
        $conn->begin_transaction();
        $stmt = $conn->prepare("SELECT device_user_id FROM leaves_record WHERE id = ? FOR UPDATE");
        $stmt->bind_param('i', $leave_id); $stmt->execute();
        $record = $stmt->get_result()->fetch_assoc(); $stmt->close();
        if (!$record) { $conn->rollback(); echo json_encode(['status'=>'error','message'=>'Leave record not found.']); exit; }
        $employeeId = (int)$record['device_user_id'];

        $stmt = $conn->prepare("DELETE FROM leaves_record WHERE id = ?");
        $stmt->bind_param('i', $leave_id); $stmt->execute(); $stmt->close();

        $headQuarter = 'Head Quarter';
        $stmt = $conn->prepare("UPDATE users1 SET posting = ? WHERE userid = ?");
        $stmt->bind_param('si', $headQuarter, $employeeId); $stmt->execute(); $stmt->close();

        $conn->commit();
        echo json_encode(['status'=>'success','message'=>'Leave record deleted and posting set to Head Quarter.']);
    } catch (Throwable $e) {
        try { $conn->rollback(); } catch (Throwable $ignore) {}
        error_log('leaves_record delete error: '.$e->getMessage());
        echo json_encode(['status'=>'error','message'=>'Delete failed: '.$e->getMessage()]);
    }
    exit;
}

// AJAX status changes handled by this page itself.
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['id'], $_POST['status'])) {
    header('Content-Type: application/json; charset=utf-8');
    $leave_id = filter_var($_POST['id'], FILTER_VALIDATE_INT);
    $new_status = strtolower(trim((string)$_POST['status']));
    $allowed = ['pending', 'approved', 'rejected', 'completed'];
    if (!$leave_id || !in_array($new_status, $allowed, true)) {
        echo json_encode(['status'=>'error','message'=>'Invalid leave ID or status.']); exit;
    }
    try {
        $conn->begin_transaction();
        $stmt = $conn->prepare("SELECT device_user_id FROM leaves_record WHERE id = ? FOR UPDATE");
        $stmt->bind_param('i', $leave_id); $stmt->execute();
        $record = $stmt->get_result()->fetch_assoc(); $stmt->close();
        if (!$record) { $conn->rollback(); echo json_encode(['status'=>'error','message'=>'Leave record not found.']); exit; }
        $employeeId = (int)$record['device_user_id'];
        $stmt = $conn->prepare("UPDATE leaves_record SET status = ? WHERE id = ?");
        $stmt->bind_param('si', $new_status, $leave_id); $stmt->execute(); $stmt->close();
        syncPosting($conn, $employeeId, $new_status);
        $conn->commit();
        echo json_encode(['status'=>'success','message'=>'Status saved in database and users1 posting synchronized.']);
    } catch (Throwable $e) {
        try { $conn->rollback(); } catch (Throwable $ignore) {}
        error_log('leaves_record status update error: '.$e->getMessage());
        echo json_encode(['status'=>'error','message'=>'Update failed: '.$e->getMessage()]);
    }
    exit;
}

// Fetch leave records
$sql = "SELECT lr.*, u.name FROM leaves_record lr JOIN users u ON lr.device_user_id = u.device_user_id ORDER BY lr.start_date DESC";
$result = $conn->query($sql);

// Fetch total leave applications today
$today = date('Y-m-d');
$total_leaves_today = $conn->query("SELECT COUNT(*) as total FROM leaves_record WHERE start_date <= '$today' AND end_date >= '$today'")->fetch_assoc()['total'];
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Leaves Record | Mines & Minerals</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <script src="https://code.jquery.com/jquery-3.6.0.min.js"></script>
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

        .dashboard-icon {
            position: absolute;
            right: 1.25rem;
            bottom: 1rem;
            font-size: 2rem;
            z-index: 1;
        }

        .box-today { background: linear-gradient(135deg, var(--copper-deep), var(--copper) 55%, var(--gold)); }
        .box-add { background: linear-gradient(135deg, var(--obsidian), var(--charcoal)); border: 1px solid rgba(224, 169, 59, 0.5); }

        .btn-box {
            background: var(--gold);
            color: var(--obsidian);
            font-weight: 700;
            border: 0;
            border-radius: 999px;
            padding: 0.55rem 1.2rem;
            position: relative;
            z-index: 1;
            margin-top: 0.6rem;
            transition: transform 0.2s, background 0.2s;
        }

        .btn-box:hover {
            background: #f0bb52;
            color: var(--obsidian);
            transform: scale(1.05);
        }

        /* Table card */
        .table-card {
            background: #fffdf9;
            border: 1px solid var(--line);
            border-top: 5px solid var(--copper);
            border-radius: 18px;
            box-shadow: 0 14px 30px rgba(34, 31, 28, 0.10);
            padding: 1.5rem;
        }

        .table-toolbar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 0.75rem;
            margin-bottom: 1rem;
        }

        .table-toolbar h5 { margin: 0; font-weight: 700; }

        .search-input {
            max-width: 290px;
            border-radius: 999px;
            border: 1px solid var(--sand-dark);
            background: var(--sand);
            padding: 0.5rem 1rem;
        }

        .search-input:focus,
        .modal .form-control:focus,
        .status-dropdown:focus {
            border-color: var(--copper);
            box-shadow: 0 0 0 0.2rem rgba(181, 112, 58, 0.22);
            background-color: #fff;
        }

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
        }

        .table thead th:first-child { border-radius: 12px 0 0 12px; }
        .table thead th:last-child { border-radius: 0 12px 12px 0; }

        .table tbody td {
            padding: 0.8rem 1rem;
            vertical-align: middle;
            border-bottom: 1px solid #f1e9d9;
            color: var(--obsidian);
        }

        .table tbody tr:last-child td { border-bottom: 0; }
        .table tbody td:first-child { font-weight: 700; }
        .table tbody td:nth-child(2),
        .table tbody td:nth-child(3) { font-variant-numeric: tabular-nums; white-space: nowrap; }

        .muted { color: var(--stone); }

        .proof-link {
            display: inline-block;
            padding: 0.3rem 0.85rem;
            border-radius: 999px;
            background: var(--sand);
            border: 1px solid var(--sand-dark);
            color: var(--copper-deep);
            font-weight: 600;
            font-size: 0.82rem;
            text-decoration: none;
            transition: background 0.2s, color 0.2s;
        }

        .proof-link:hover { background: var(--copper); color: #fff; }

        /* Status dropdown, coloured by current status */
        .status-dropdown {
            min-width: 140px;
            border-radius: 999px;
            font-weight: 600;
            font-size: 0.85rem;
            padding: 0.4rem 2rem 0.4rem 0.9rem;
            border: 1px solid transparent;
        }

        .status-pending { background-color: #fbecc8; color: #8a5d0a; border-color: #f0d79a; }
        .status-approved { background-color: #d8efe7; color: #1f5c4a; border-color: #aedccd; }
        .status-rejected { background-color: #f8dfd7; color: #983520; border-color: #eeb7a8; }
        .status-completed { background-color: #e9e2d3; color: #5c5346; border-color: #d6cab2; }

        .btn-delete {
            background: var(--rust);
            color: #fff;
            border: 0;
            border-radius: 999px;
            padding: 0.35rem 1rem;
            font-weight: 600;
            transition: background 0.2s, transform 0.2s;
        }

        .btn-delete:hover {
            background: var(--rust-deep);
            color: #fff;
            transform: scale(1.05);
        }

        .no-results {
            display: none;
            text-align: center;
            padding: 2rem 0 1rem;
            color: var(--stone);
        }

        /* Modal */
        .modal-content {
            border: 0;
            border-radius: 18px;
            overflow: hidden;
            box-shadow: 0 24px 60px rgba(34, 31, 28, 0.35);
        }

        .modal-header {
            background: linear-gradient(100deg, var(--obsidian), var(--charcoal));
            color: #fff;
            border-bottom: 4px solid var(--gold);
        }

        .modal-header .btn-close { filter: invert(1); }
        .modal-body { background: #fffdf9; }

        .modal label {
            font-weight: 600;
            color: var(--charcoal);
            margin-bottom: 0.3rem;
        }

        .modal .form-control {
            border-radius: 10px;
            border: 1px solid var(--sand-dark);
            background: var(--sand);
        }

        .employee-field { position: relative; }

        #employeeSuggestions {
            position: absolute;
            top: 100%;
            left: 0;
            right: 0;
            z-index: 30;
            margin-top: 4px;
            border-radius: 12px;
            overflow: hidden;
            max-height: 220px;
            overflow-y: auto;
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

        .btn-add {
            background: var(--malachite);
            color: #fff;
            border: 0;
            border-radius: 999px;
            padding: 0.55rem 1.5rem;
            font-weight: 700;
        }

        .btn-add:hover { background: var(--malachite-deep); color: #fff; }

        /* Floating QR button (right side) + tooltip + pop-up */
        .qr-fab-wrap { position: fixed; right: 18px; top: 50%; transform: translateY(-50%); z-index: 1040; }
        .qr-fab {
            position: relative; width: 58px; height: 58px; border: 0; border-radius: 50%;
            display: flex; align-items: center; justify-content: center; padding: 0;
            color: var(--obsidian);
            background: linear-gradient(145deg, #f4cf73 0%, var(--gold) 50%, var(--copper) 100%);
            box-shadow: 0 6px 18px rgba(0,0,0,.35), inset 0 0 0 2px rgba(255,255,255,.35);
            cursor: pointer; transition: transform .2s ease, box-shadow .2s ease;
        }
        .qr-fab svg { width: 30px; height: 30px; }
        .qr-fab::before {
            content: ""; position: absolute; inset: 0; border-radius: 50%;
            border: 2px solid var(--gold); animation: qr-ring 2.2s ease-out infinite; pointer-events: none;
        }
        @keyframes qr-ring { 0% { transform: scale(1); opacity: .85; } 80%,100% { transform: scale(1.75); opacity: 0; } }
        .qr-fab:hover, .qr-fab:focus-visible {
            transform: scale(1.1); outline: none;
            box-shadow: 0 10px 26px rgba(0,0,0,.45), 0 0 0 4px rgba(224,169,59,.35), inset 0 0 0 2px rgba(255,255,255,.45);
        }
        .qr-fab:hover::before, .qr-fab:focus-visible::before { animation: none; opacity: 0; }
        .qr-tip {
            position: absolute; right: calc(100% + 16px); top: 50%; transform: translate(6px, -50%);
            padding: 7px 13px; border-radius: 8px; border: 1px solid rgba(224,169,59,.7);
            background: rgba(34,31,28,.97); color: #fff; font-size: .85rem; font-weight: 600; white-space: nowrap;
            box-shadow: 0 6px 16px rgba(0,0,0,.4); opacity: 0; visibility: hidden; pointer-events: none;
            transition: opacity .18s ease, transform .18s ease, visibility .18s;
        }
        .qr-tip::after {
            content: ""; position: absolute; right: -6px; top: 50%; width: 10px; height: 10px;
            background: rgba(34,31,28,.97); border-top: 1px solid rgba(224,169,59,.7); border-right: 1px solid rgba(224,169,59,.7);
            transform: translateY(-50%) rotate(45deg);
        }
        .qr-fab-wrap:hover .qr-tip, .qr-fab:focus-visible + .qr-tip { opacity: 1; visibility: visible; transform: translate(0, -50%); }
        .qr-modal {
            position: fixed; inset: 0; display: flex; align-items: center; justify-content: center; padding: 16px;
            background: rgba(20,16,12,.72); -webkit-backdrop-filter: blur(3px); backdrop-filter: blur(3px);
            opacity: 0; visibility: hidden; transition: opacity .2s ease, visibility .2s; z-index: 1050;
        }
        .qr-modal.open { opacity: 1; visibility: visible; }
        .qr-dialog {
            position: relative; width: 100%; max-width: 370px; padding: 24px 22px 20px; text-align: center; color: #f1f1f1;
            background: rgba(34,31,28,.98); border: 1px solid rgba(224,169,59,.55); border-radius: 14px;
            box-shadow: 0 14px 40px rgba(0,0,0,.6); transform: translateY(12px) scale(.96); transition: transform .22s ease;
        }
        .qr-modal.open .qr-dialog { transform: none; }
        .qr-dialog h5 { color: var(--gold); font-size: 1.15rem; font-weight: 700; margin: 0 0 4px; }
        .qr-dialog p { color: #d8d2c8; font-size: .82rem; margin: 0 0 14px; }
        .qr-frame { width: 285px; max-width: 100%; margin: 0 auto 14px; padding: 16px; background: #fff; border-radius: 10px; box-shadow: 0 4px 14px rgba(0,0,0,.4); line-height: 0; }
        #qrcode img, #qrcode canvas { display: block; width: 100% !important; height: auto !important; }
        .qr-close { position: absolute; top: 6px; right: 12px; border: 0; background: none; color: #d9d9d9; font-size: 1.7rem; line-height: 1; cursor: pointer; }
        .qr-close:hover { color: var(--gold); }
        .qr-dl { border: 0; border-radius: 8px; padding: 6px 16px; font-weight: 700; font-size: .85rem; background: var(--gold); color: var(--obsidian); }
        .qr-dl:hover { background: #f0c25c; }
        @media (prefers-reduced-motion: reduce) { .qr-fab::before { animation: none; } .qr-fab, .qr-tip, .qr-modal, .qr-dialog { transition: none; } }

        /* Mobile only: hide Home and Logout (computer par show rehte hain) */
        @media (max-width: 767.98px) {
            .navbar-custom .navbar-toggler,
            .navbar-custom #navbarNav { display: none !important; }
            .qr-fab-wrap { display: none; } /* QR button sirf computer par dikhao */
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
            <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navbarNav">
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
        <h2 class="page-title">Leaves Record</h2>
        <p class="page-sub">Review leave applications, update their status and add new records.</p>

        <div class="row mb-4 g-4">
            <div class="col-md-6 col-lg-4">
                <div class="dashboard-box box-today">
                    <h3>Today's Leave Applications</h3>
                    <p class="big"><?php echo $total_leaves_today; ?></p>
                    <span class="dashboard-icon">📅</span>
                </div>
            </div>
            <div class="col-md-6 col-lg-4">
                <div class="dashboard-box box-add">
                    <h3>Add Leave Record</h3>
                    <button class="btn btn-box" data-bs-toggle="modal" data-bs-target="#addLeaveModal">Add Leave</button>
                    <span class="dashboard-icon">➕</span>
                </div>
            </div>
        </div>

        <div class="table-card">
            <div class="table-toolbar">
                <h5>All leave records</h5>
                <input type="text" id="searchBox" class="form-control search-input" placeholder="Search name, date or description">
            </div>
            <div class="table-responsive">
                <table class="table table-hover" id="leavesTable">
                    <thead>
                        <tr>
                            <th>Employee Name</th>
                            <th>Start Date</th>
                            <th>End Date</th>
                            <th>Description</th>
                            <th>Proof</th>
                            <th>Status</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php while ($row = $result->fetch_assoc()): ?>
                            <tr id="row_<?php echo $row['id']; ?>">
                                <td><?php echo htmlspecialchars($row['name']); ?></td>
                                <td><?php echo htmlspecialchars($row['start_date']); ?></td>
                                <td><?php echo htmlspecialchars($row['end_date']); ?></td>
                                <td><?php echo htmlspecialchars($row['description']); ?></td>
                                <td>
                                    <?php if ($row['proof_image']): ?>
                                        <a class="proof-link" href="uploads/<?php echo htmlspecialchars($row['proof_image']); ?>" target="_blank">View</a>
                                    <?php else: ?>
                                        <span class="muted">No Proof</span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <select class="form-select status-dropdown status-<?php echo htmlspecialchars($row['status']); ?>" data-id="<?php echo $row['id']; ?>">
                                        <option value="pending" <?php echo ($row['status'] == 'pending') ? 'selected' : ''; ?>>Pending</option>
                                        <option value="approved" <?php echo ($row['status'] == 'approved') ? 'selected' : ''; ?>>Approved</option>
                                        <option value="rejected" <?php echo ($row['status'] == 'rejected') ? 'selected' : ''; ?>>Rejected</option>
                                        <option value="completed" <?php echo ($row['status'] == 'completed') ? 'selected' : ''; ?>>Completed</option>
                                    </select>
                                </td>
                                <td>
                                    <button class="btn btn-delete btn-sm delete-btn" data-id="<?php echo $row['id']; ?>">Delete</button>
                                </td>
                            </tr>
                        <?php endwhile; ?>
                    </tbody>
                </table>
            </div>
            <div class="no-results" id="noResults">No leave records match your search.</div>
        </div>
    </div>

    <div class="modal fade" id="addLeaveModal" tabindex="-1">
        <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content">
                <div class="modal-header">
                    <h5 class="modal-title">Add Leave</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body">
                    <form id="leaveForm" enctype="multipart/form-data">
                        <div class="mb-3 employee-field">
                            <label for="employeeSearch">Search Employee</label>
                            <input type="text" class="form-control" id="employeeSearch" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" placeholder="Type to search...">
                            <input type="hidden" id="employeeID" name="employee_id" required>
                            <div id="employeeSuggestions" class="list-group"></div>
                        </div>
                        <div class="mb-3">
                            <label for="startDateLeave">Start Date</label>
                            <input type="date" class="form-control" id="startDateLeave" name="start_date" required>
                        </div>
                        <div class="mb-3">
                            <label for="endDateLeave">End Date</label>
                            <input type="date" class="form-control" id="endDateLeave" name="end_date" required>
                        </div>
                        <div class="mb-3">
                            <label for="descriptionLeave">Description</label>
                            <textarea class="form-control" id="descriptionLeave" name="description" required></textarea>
                        </div>
                        <div class="mb-3">
                            <label for="proofImage">Upload Proof</label>
                            <input type="file" class="form-control" id="proofImage" name="proof_image">
                        </div>
                        <button type="submit" class="btn btn-add">Submit Leave</button>
                    </form>
                </div>
            </div>
        </div>
    </div>
    <script>
    $(document).ready(function () {

        $(".status-dropdown").change(function () {
            var leaveId = $(this).data("id");
            var newStatus = $(this).val();

            $.post("leaves_record.php", { id: leaveId, status: newStatus }, function(response) {
                alert(response.message);
                if (response.status === "success") { location.reload(); }
            }, "json").fail(function(xhr) {
                alert("Status update failed. " + (xhr.responseText || ""));
            });
        });

        // 'input' event mobile keyboards par bhi chalta hai (keyup mobile par aksar fire nahi hota)
        var searchTimer = null, searchSeq = 0;
        $("#employeeSearch").on("input", function () {
            var query = $.trim($(this).val());
            $("#employeeID").val("");
            clearTimeout(searchTimer);
            if (query.length < 1) { $("#employeeSuggestions").empty().hide(); return; }
            searchTimer = setTimeout(function () {
                var seq = ++searchSeq;
                $.post("leaves_record.php", { employee_query: query }, function (list) {
                    if (seq !== searchSeq) return; // purana jawab ignore karo
                    var box = $("#employeeSuggestions").empty();
                    if (!list.length) {
                        box.append($('<div class="list-group-item muted">No employee found</div>'));
                    } else {
                        $.each(list, function (i, emp) {
                            box.append($('<div class="list-group-item suggestion-item"></div>')
                                .attr("data-id", emp.device_user_id)
                                .text(emp.name));
                        });
                    }
                    box.show();
                }, "json");
            }, 200);
        });

        $(document).on("click", ".suggestion-item", function () {
            var employeeName = $(this).text();
            var employeeID = $(this).data("id");
            $("#employeeSearch").val(employeeName);
            $("#employeeID").val(employeeID);
            $("#employeeSuggestions").hide();
        });

        $("#leaveForm").on("submit", function (e) {
            e.preventDefault();
            var employeeId = $("#employeeID").val();
            var startDate = $("#startDateLeave").val();
            var endDate = $("#endDateLeave").val();
            if (!employeeId) { alert("Please select an employee from the suggestions."); return; }
            if (!startDate || !endDate || endDate < startDate) { alert("Please enter valid start and end dates."); return; }
            var formData = new FormData(this);
            var submitButton = $(this).find('button[type="submit"]');
            submitButton.prop('disabled', true).text('Saving...');
            $.ajax({
                url: "add_leave.php", type: "POST", data: formData,
                processData: false, contentType: false, dataType: "json",
                success: function (res) {
                    alert(res.message || "Server response received.");
                    if (res.status === "success") { location.reload(); }
                },
                error: function (xhr) {
                    var msg = "Submission failed.";
                    try { var r = JSON.parse(xhr.responseText); if (r.message) msg = r.message; }
                    catch (e) { if (xhr.responseText) msg += "\n" + xhr.responseText.substring(0,500); }
                    alert(msg);
                },
                complete: function () { submitButton.prop('disabled', false).text('Submit Leave'); }
            });
        });

        $(document).on("click", ".delete-btn", function () {
            var leaveId = $(this).data("id");

            if (confirm("Are you sure you want to delete this leave record?")) {
                $.ajax({
                    url: "leaves_record.php",
                    type: "POST",
                    data: { action: "delete", id: leaveId },
                    dataType: "json",
                    success: function (response) {
                        if (response.status === "success") {
                            alert(response.message);
                            $("#row_" + leaveId).fadeOut(); // Hide the row
                        } else {
                            alert(response.message);
                        }
                    },
                    error: function () {
                        alert("An error occurred while deleting the record.");
                    }
                });
            }
        });

        // Live search
        $("#searchBox").on("input", function () {
            var q = $(this).val().toLowerCase();
            var visible = 0;
            $("#leavesTable tbody tr").each(function () {
                var match = $(this).text().toLowerCase().indexOf(q) > -1;
                $(this).toggle(match);
                if (match) visible++;
            });
            $("#noResults").toggle(visible === 0);
        });
    });
    </script>

    <?php if ($isAdmin && $qrLeavesUrl !== ''): ?>
    <!-- Floating QR button (right side) + tooltip -->
    <div class="qr-fab-wrap">
        <button type="button" id="qr-fab" class="qr-fab" aria-label="Click to scan QR code" aria-haspopup="dialog" aria-controls="qr-modal">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <rect x="3" y="3" width="7" height="7" rx="1.2"/>
                <rect x="14" y="3" width="7" height="7" rx="1.2"/>
                <rect x="3" y="14" width="7" height="7" rx="1.2"/>
                <rect x="5.6" y="5.6" width="1.8" height="1.8" fill="currentColor" stroke="none"/>
                <rect x="16.6" y="5.6" width="1.8" height="1.8" fill="currentColor" stroke="none"/>
                <rect x="5.6" y="16.6" width="1.8" height="1.8" fill="currentColor" stroke="none"/>
                <path d="M14 14h2.5v2.5H14zM19 14h2M14 19.5V21M17.5 17.5H21v3.5h-3.5z"/>
            </svg>
        </button>
        <span class="qr-tip" role="tooltip">Click to scan QR code</span>
    </div>

    <!-- QR pop-up -->
    <div id="qr-modal" class="qr-modal" role="dialog" aria-modal="true" aria-labelledby="qr-title" aria-hidden="true">
        <div class="qr-dialog">
            <button type="button" id="qr-close" class="qr-close" aria-label="Close">&times;</button>
            <h5 id="qr-title">Scan QR Code</h5>
            <p>Scan with any mobile camera to open the Leaves Record page.</p>
            <div class="qr-frame"><div id="qrcode" role="img" aria-label="QR code that opens the Leaves Record page"></div></div>
            <button type="button" id="qr-download" class="qr-dl">Download QR</button>
        </div>
    </div>

    <script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script>
    <script>
    (function () {
        // The QR code holds the ENCRYPTED address of this page (made by PHP with the computer's Wi-Fi IP,
        // so it opens on any mobile on the same network).
        var QR_URL = <?php echo json_encode($qrLeavesUrl, JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT); ?>;
        var fab = document.getElementById('qr-fab');
        var modal = document.getElementById('qr-modal');
        var closeBtn = document.getElementById('qr-close');
        var box = document.getElementById('qrcode');
        var made = false;

        function makeQr() {
            if (made) { return; }
            try {
                new QRCode(box, { text: QR_URL, width: 520, height: 520, correctLevel: QRCode.CorrectLevel.M });
                made = true;
            } catch (e) {
                box.innerHTML = '<span style="color:#b4492d;font:600 14px sans-serif;line-height:1.4;display:block;">QR code could not be created.</span>';
            }
        }
        function openQr() {
            makeQr();
            modal.classList.add('open');
            modal.setAttribute('aria-hidden', 'false');
            closeBtn.focus();
        }
        function closeQr() {
            modal.classList.remove('open');
            modal.setAttribute('aria-hidden', 'true');
            fab.focus();
        }
        fab.addEventListener('click', openQr);
        closeBtn.addEventListener('click', closeQr);
        modal.addEventListener('click', function (e) { if (e.target === modal) { closeQr(); } });
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && modal.classList.contains('open')) { closeQr(); }
        });

        document.getElementById('qr-download').addEventListener('click', function () {
            var src = box.querySelector('canvas');
            if (!src) { return; }
            var m = 48, cv = document.createElement('canvas');           // white margin around the code
            cv.width = cv.height = src.width + m * 2;
            var ctx = cv.getContext('2d');
            ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, cv.width, cv.height);
            ctx.drawImage(src, m, m);
            var a = document.createElement('a');
            a.download = 'leaves-record-qr.png';
            a.href = cv.toDataURL('image/png');
            document.body.appendChild(a); a.click(); document.body.removeChild(a);
        });
    })();
    </script>
    <?php endif; ?>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
    <?php
    // Page khulte hi location save: admin ho to admin ke naam par, QR se phone par khule to "QR Scan - Leaves Record" ke naam par
    $AUTO_LOC_ID    = $isAdmin ? (string)$_SESSION['device_user_id'] : '';
    $AUTO_LOC_LABEL = $isAdmin ? '' : 'QR Scan - Leaves Record';
    include __DIR__ . '/capture_location.php';
    ?>
</body>
</html>
