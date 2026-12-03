<?php
session_start();
include 'db.php';

// Ensure only admins can access this page
if (!isset($_SESSION['device_user_id']) || $_SESSION['role'] !== 'admin') {
    header("Location: login.php");
    exit;
}

// Fetch occasional holidays from the database
$sql = "SELECT * FROM occasional_leaves ORDER BY start_date DESC";
$result = $conn->query($sql);

// Generate weekends for the year
$year = date("Y");
$weekends = [];
$start_date = strtotime("$year-01-01");
$end_date = strtotime("$year-12-31");

for ($date = $start_date; $date <= $end_date; $date = strtotime("+1 day", $date)) {
    $dayOfWeek = date("N", $date); // 6 = Saturday, 7 = Sunday
    if ($dayOfWeek == 6 || $dayOfWeek == 7) {
        $weekends[] = date("Y-m-d", $date);
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Occasional Leaves | Mines & Minerals</title>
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
            min-height: 160px;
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

        .dashboard-box .note {
            margin: 0.4rem 0 0;
            font-size: 0.85rem;
            opacity: 0.88;
            max-width: 80%;
        }

        .dashboard-icon {
            position: absolute;
            right: 1.25rem;
            bottom: 1rem;
            font-size: 2rem;
            z-index: 1;
        }

        .box-weekends { background: linear-gradient(135deg, var(--malachite-deep), var(--malachite) 65%, #4fa78b); }
        .box-holidays { background: linear-gradient(135deg, var(--copper-deep), var(--copper) 60%, #d08a4e); }
        .box-add-holiday { background: linear-gradient(135deg, var(--obsidian), var(--charcoal)); border: 1px solid rgba(224, 169, 59, 0.5); }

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

        .table-toolbar h5 {
            margin: 0;
            font-weight: 700;
        }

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
            background: #fff;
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
            font-variant-numeric: tabular-nums;
        }

        .table tbody tr:last-child td { border-bottom: 0; }

        /* Holiday rows get a copper edge, weekend rows are quieter */
        .row-holiday td:first-child { border-left: 4px solid var(--copper); font-weight: 600; }
        .row-weekend td { color: var(--stone); background: rgba(231, 220, 200, 0.22); }

        .tag {
            display: inline-block;
            padding: 0.3rem 0.8rem;
            border-radius: 999px;
            font-weight: 600;
            font-size: 0.78rem;
            white-space: nowrap;
        }

        .tag-weekend { background: #d8efe7; color: #1f5c4a; }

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

        .btn-locked {
            background: var(--sand-dark);
            color: var(--stone);
            border: 0;
            border-radius: 999px;
            padding: 0.35rem 1rem;
            font-weight: 600;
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

        .btn-add {
            background: var(--malachite);
            color: #fff;
            border: 0;
            border-radius: 999px;
            padding: 0.55rem 1.5rem;
            font-weight: 700;
        }

        .btn-add:hover {
            background: var(--malachite-deep);
            color: #fff;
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
                    <li class="nav-item">
                        <a class="nav-link active" href="admin_dashboard.php">Home</a>
                    </li>
                    <li class="nav-item">
                        <a href="logout.php" class="nav-link btn-logout">Logout</a>
                    </li>
                </ul>
            </div>
        </div>
    </nav>

    <div class="container py-5">
        <h2 class="page-title">Occasional Leaves &amp; Weekends</h2>
        <p class="page-sub">Add special holidays. Weekends for <?php echo htmlspecialchars($year); ?> are set automatically.</p>

        <div class="row mb-4 g-4">
            <div class="col-md-4">
                <div class="dashboard-box box-weekends">
                    <h3>Auto-Generated Weekends</h3>
                    <p class="big"><?php echo count($weekends); ?> <small>days</small></p>
                    <p class="note">Weekends are automatically set for the whole year.</p>
                    <span class="dashboard-icon">🗓️</span>
                </div>
            </div>
            <div class="col-md-4">
                <div class="dashboard-box box-holidays">
                    <h3>Occasional Holidays</h3>
                    <p class="big"><?php echo (int)$result->num_rows; ?> <small>added</small></p>
                    <span class="dashboard-icon">🎉</span>
                </div>
            </div>
            <div class="col-md-4">
                <div class="dashboard-box box-add-holiday">
                    <h3>Add Occasional Holiday</h3>
                    <button class="btn btn-box" data-bs-toggle="modal" data-bs-target="#addHolidayModal">Add Holiday</button>
                    <span class="dashboard-icon">➕</span>
                </div>
            </div>
        </div>

        <div class="table-card">
            <div class="table-toolbar">
                <h5>Holidays &amp; weekends</h5>
                <input type="text" id="searchBox" class="form-control search-input" placeholder="Search date or description">
            </div>
            <div class="table-responsive">
                <table class="table table-hover" id="leavesTable">
                    <thead>
                        <tr>
                            <th>Start Date</th>
                            <th>End Date</th>
                            <th>Description</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php while ($row = $result->fetch_assoc()): ?>
                            <tr id="row_<?php echo (int)$row['id']; ?>" class="row-holiday">
                                <td><?php echo htmlspecialchars($row['start_date']); ?></td>
                                <td><?php echo htmlspecialchars($row['end_date']); ?></td>
                                <td><?php echo htmlspecialchars($row['description']); ?></td>
                                <td>
                                    <button class="btn btn-delete btn-sm delete-btn" data-id="<?php echo (int)$row['id']; ?>">Delete</button>
                                </td>
                            </tr>
                        <?php endwhile; ?>

                        <?php foreach ($weekends as $weekend): ?>
                            <tr class="row-weekend">
                                <td><?php echo $weekend; ?></td>
                                <td><?php echo $weekend; ?></td>
                                <td><span class="tag tag-weekend">Weekend</span></td>
                                <td><button class="btn btn-locked btn-sm" disabled>Cannot Delete</button></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
            <div class="no-results" id="noResults">No dates match your search.</div>
        </div>
    </div>

    <div class="modal fade" id="addHolidayModal" tabindex="-1">
        <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content">
                <div class="modal-header">
                    <h5 class="modal-title">Add Occasional Holiday</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body">
                    <form id="holidayForm">
                        <div class="mb-3">
                            <label for="startDate">Start Date</label>
                            <input type="date" class="form-control" id="startDate" name="start_date" required>
                        </div>
                        <div class="mb-3">
                            <label for="endDate">End Date</label>
                            <input type="date" class="form-control" id="endDate" name="end_date" required>
                        </div>
                        <div class="mb-3">
                            <label for="description">Description</label>
                            <input type="text" class="form-control" id="description" name="description" required>
                        </div>
                        <button type="submit" class="btn btn-add">Add Holiday</button>
                    </form>
                </div>
            </div>
        </div>
    </div>

    <script>
       $(document).ready(function () {
            $("#holidayForm").on('submit', function (e) { // Changed to event delegation for form submit
                e.preventDefault();

                $.ajax({
                    url: "add_holiday.php",
                    type: "POST",
                    data: $(this).serialize(),
                    dataType: "json",
                    success: function (response) {
                        if (response.status === "success") {
                            alert("Holiday added successfully!");
                            $('#addHolidayModal').modal('hide'); // Hide modal after success
                            location.reload(); // Reload page to show updated holidays
                        } else {
                            alert("Error: " + response.message);
                        }
                    },
                    error: function () {
                        alert("An unexpected error occurred.");
                    }
                });
            });

            $(".delete-btn").click(function () {
                var id = $(this).data("id");
                if (confirm("Are you sure you want to delete this holiday?")) {
                    $.post("delete_holiday.php", { id: id }, function(response) {
                        if (response.status === "success") {
                            $("#row_" + id).fadeOut();
                        } else {
                            alert(response.message);
                        }
                    }, "json");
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

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
