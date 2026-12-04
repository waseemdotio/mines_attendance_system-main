<?php
session_start();
include 'db.php';

// Only a logged-in employee can open this page
if (!isset($_SESSION['device_user_id'])) {
    header("Location: login.php");
    exit;
}

function h($v) { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }

// Get logged-in employee's ID (every query below is limited to this one user)
$device_user_id = $_SESSION['device_user_id'];
$current_year = date("Y");

// Employee name (shown in the table, same as the Leaves Record page)
$stmt = $conn->prepare("SELECT name FROM users WHERE device_user_id = ? LIMIT 1");
$stmt->bind_param("i", $device_user_id);
$stmt->execute();
$employee_name = $stmt->get_result()->fetch_assoc()['name'] ?? 'Employee';
$stmt->close();

// Fetch total verified leaves for the current year
$query = "SELECT COUNT(*) AS total_verified FROM leaves_record 
          WHERE device_user_id = ? AND status = 'approved' AND YEAR(start_date) = ?";
$stmt = $conn->prepare($query);
$stmt->bind_param("ii", $device_user_id, $current_year);
$stmt->execute();
$result = $stmt->get_result();
$row = $result->fetch_assoc();
$total_verified = $row['total_verified'] ?? 0;
$stmt->close();

// Fetch employee's leave records
$query = "SELECT start_date, end_date, description, proof_image, status FROM leaves_record 
          WHERE device_user_id = ? ORDER BY start_date DESC";
$stmt = $conn->prepare($query);
$stmt->bind_param("i", $device_user_id);
$stmt->execute();
$leave_records = $stmt->get_result();
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>My Leave Records | Mines & Minerals</title>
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
        .modal .form-control:focus {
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

        /* Status (read only for the employee), coloured by status */
        .status-badge {
            display: inline-block;
            min-width: 110px;
            text-align: center;
            border-radius: 999px;
            font-weight: 600;
            font-size: 0.85rem;
            padding: 0.4rem 0.9rem;
            border: 1px solid transparent;
        }

        .status-pending { background-color: #fbecc8; color: #8a5d0a; border-color: #f0d79a; }
        .status-approved { background-color: #d8efe7; color: #1f5c4a; border-color: #aedccd; }
        .status-rejected { background-color: #f8dfd7; color: #983520; border-color: #eeb7a8; }
        .status-completed { background-color: #e9e2d3; color: #5c5346; border-color: #d6cab2; }

        .no-results {
            display: none;
            text-align: center;
            padding: 2rem 0 1rem;
            color: var(--stone);
        }

        .no-records {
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

        .btn-add {
            background: var(--malachite);
            color: #fff;
            border: 0;
            border-radius: 999px;
            padding: 0.55rem 1.5rem;
            font-weight: 700;
        }

        .btn-add:hover { background: var(--malachite-deep); color: #fff; }
    </style>
</head>
<body>

    <nav class="navbar navbar-expand-lg navbar-dark navbar-custom">
        <div class="container-fluid px-4">
            <a class="navbar-brand" href="employee_dashboard.php">
                <span class="brand-badge">⛏️</span>
                <span class="brand-text">Employee Dashboard<small>Mines &amp; Minerals Department</small></span>
            </a>
            <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navbarNav">
                <span class="navbar-toggler-icon"></span>
            </button>
            <div class="collapse navbar-collapse" id="navbarNav">
                <ul class="navbar-nav ms-auto align-items-lg-center">
                    <li class="nav-item"><a class="nav-link active" href="employee_dashboard.php">Home</a></li>
                    <li class="nav-item"><a href="logout.php" class="nav-link btn-logout">Logout</a></li>
                </ul>
            </div>
        </div>
    </nav>

    <div class="container py-5">
        <h2 class="page-title">Leaves Record</h2>
        <p class="page-sub">Your leave applications. Apply for a new leave and follow its status.</p>

        <div class="row mb-4 g-4">
            <div class="col-md-6 col-lg-4">
                <div class="dashboard-box box-today">
                    <h3>Total Verified Leaves (<?php echo h($current_year); ?>)</h3>
                    <p class="big"><?php echo (int)$total_verified; ?></p>
                    <span class="dashboard-icon">📅</span>
                </div>
            </div>
            <div class="col-md-6 col-lg-4">
                <div class="dashboard-box box-add">
                    <h3>Add Leave Record</h3>
                    <button class="btn btn-box" data-bs-toggle="modal" data-bs-target="#leaveModal">Add Leave</button>
                    <span class="dashboard-icon">➕</span>
                </div>
            </div>
        </div>

        <!-- Leave Table -->
        <div class="table-card">
            <div class="table-toolbar">
                <h5>My leave records</h5>
                <input type="text" id="searchBox" class="form-control search-input" placeholder="Search date, description or status">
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
                        </tr>
                    </thead>
                    <tbody>
                        <?php $has_rows = false; while ($row = $leave_records->fetch_assoc()) { $has_rows = true; ?>
                            <tr>
                                <td><?php echo h($employee_name); ?></td>
                                <td><?php echo h($row['start_date']); ?></td>
                                <td><?php echo h($row['end_date']); ?></td>
                                <td><?php echo h($row['description']); ?></td>
                                <td>
                                    <?php if ($row['proof_image']) { ?>
                                        <a class="proof-link" href="uploads/<?php echo h($row['proof_image']); ?>" target="_blank">View</a>
                                    <?php } else { ?>
                                        <span class="muted">No Proof</span>
                                    <?php } ?>
                                </td>
                                <td><span class="status-badge status-<?php echo h(strtolower((string)$row['status'])); ?>"><?php echo h(ucfirst((string)$row['status'])); ?></span></td>
                            </tr>
                        <?php } ?>
                    </tbody>
                </table>
            </div>
            <?php if (!$has_rows): ?>
                <div class="no-records">You have not added any leave yet.</div>
            <?php endif; ?>
            <div class="no-results" id="noResults">No leave records match your search.</div>
        </div>
    </div>

    <!-- Leave Request Modal -->
    <div class="modal fade" id="leaveModal" tabindex="-1" aria-labelledby="leaveModalLabel" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content">
                <div class="modal-header">
                    <h5 class="modal-title" id="leaveModalLabel">Apply for Leave</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body">
                    <form id="leaveForm" enctype="multipart/form-data">
                        <div class="mb-3">
                            <label for="start_date" class="form-label">Start Date</label>
                            <input type="date" class="form-control" id="start_date" name="start_date" required>
                        </div>
                        <div class="mb-3">
                            <label for="end_date" class="form-label">End Date</label>
                            <input type="date" class="form-control" id="end_date" name="end_date" required>
                        </div>
                        <div class="mb-3">
                            <label for="description" class="form-label">Description</label>
                            <textarea class="form-control" id="description" name="description" required></textarea>
                        </div>
                        <div class="mb-3">
                            <label for="proof_image" class="form-label">Upload Proof</label>
                            <input type="file" class="form-control" id="proof_image" name="proof_image">
                        </div>
                        <button type="submit" class="btn btn-add">Submit Leave</button>
                    </form>
                </div>
            </div>
        </div>
    </div>

    <script>
        $("#leaveForm").submit(function(e) {
            e.preventDefault();

            var startDate = $("#start_date").val();
            var endDate = $("#end_date").val();
            if (!startDate || !endDate || endDate < startDate) {
                alert("Please enter valid start and end dates.");
                return;
            }

            var formData = new FormData(this);
            var submitButton = $(this).find('button[type="submit"]');
            submitButton.prop('disabled', true).text('Saving...');

            $.ajax({
                url: "process_leave.php",
                type: "POST",
                data: formData,
                contentType: false,
                processData: false,
                success: function(response) {
                    alert(response);
                    location.reload();
                },
                error: function() {
                    alert("Submission failed. Please try again.");
                },
                complete: function() {
                    submitButton.prop('disabled', false).text('Submit Leave');
                }
            });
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
            $("#noResults").toggle(visible === 0 && $("#leavesTable tbody tr").length > 0);
        });
    </script>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
