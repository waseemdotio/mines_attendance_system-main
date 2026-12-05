<?php
// employee_manage_user.php - looks like Manage Users, but shows ONLY the logged-in user's own data
session_start();
include 'db.php';

if (!isset($_SESSION['device_user_id'])) {
    header("Location: login.php");
    exit;
}
if (($_SESSION['role'] ?? '') !== 'employee') {
    header("Location: admin_dashboard.php");
    exit;
}

// only the row of the logged-in user (prepared statement, device_user_id comes from the session)
$stmt = $conn->prepare("SELECT id, device_user_id, name, email, department, role, status, profile_picture FROM users WHERE device_user_id = ? LIMIT 1");
$stmt->bind_param('s', $_SESSION['device_user_id']);
$stmt->execute();
$me = $stmt->get_result()->fetch_assoc();
$stmt->close();
if (!$me) {
    header("Location: logout.php");
    exit;
}
$rows = [$me];

// the three boxes: only this user's status counts
$activeCount   = ($me['status'] === 'Active') ? 1 : 0;
$disabledCount = ($me['status'] === 'Resigned/Retired') ? 1 : 0;
$onLeaveCount  = ($me['status'] === 'On Leave') ? 1 : 0;
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Personal Profile | Mines & Minerals</title>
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

        .box-active { background: linear-gradient(135deg, var(--malachite-deep), var(--malachite) 65%, #4fa78b); }
        .box-disabled { background: linear-gradient(135deg, var(--rust-deep), var(--rust) 65%, #d1694a); }
        .box-leave { background: linear-gradient(135deg, var(--copper-deep), var(--copper) 55%, var(--gold)); }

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
            padding: 0.85rem 1rem;
            vertical-align: middle;
            border-bottom: 1px solid #f1e9d9;
            color: var(--obsidian);
        }

        .table tbody tr:last-child td { border-bottom: 0; }

        .avatar {
            width: 38px;
            height: 38px;
            border-radius: 12px;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            font-weight: 700;
            color: #fff;
            background: linear-gradient(135deg, var(--copper), var(--gold));
            margin-right: 0.75rem;
            flex-shrink: 0;
        }

        .avatar-img {
            width: 38px;
            height: 38px;
            border-radius: 12px;
            object-fit: cover;
            margin-right: 0.75rem;
            flex-shrink: 0;
            border: 2px solid var(--sand-dark);
        }

        /* no picture: empty frame */
        .avatar-empty {
            width: 38px;
            height: 38px;
            border-radius: 12px;
            margin-right: 0.75rem;
            flex-shrink: 0;
            background: var(--sand);
            border: 2px dashed var(--sand-dark);
        }

        .edit-preview {
            width: 96px;
            height: 96px;
            border-radius: 18px;
            object-fit: cover;
            border: 2px solid var(--sand-dark);
            background: var(--sand);
            display: block;
        }

        .edit-preview-empty {
            width: 96px;
            height: 96px;
            border-radius: 18px;
            border: 2px dashed var(--sand-dark);
            background: var(--sand);
        }

        .user-cell {
            display: flex;
            align-items: center;
            font-weight: 600;
        }

        .muted { color: var(--stone); }

        .badge-role,
        .badge-status {
            display: inline-block;
            padding: 0.4rem 0.85rem;
            border-radius: 999px;
            font-weight: 600;
            font-size: 0.78rem;
            white-space: nowrap;
        }

        .badge-admin { background: #f8dfd7; color: #983520; }
        .badge-employee { background: #e9e2d3; color: #5c5346; }

        .status-active { background: #d8efe7; color: #1f5c4a; }
        .status-leave { background: #fbecc8; color: #8a5d0a; }
        .status-resigned { background: #f8dfd7; color: #983520; }

        .id-pill {
            background: var(--sand);
            color: var(--copper-deep);
            border: 1px solid var(--sand-dark);
            padding: 0.2rem 0.6rem;
            border-radius: 8px;
            font-weight: 600;
            font-size: 0.85rem;
        }

        .btn-edit {
            background: var(--copper);
            color: #fff;
            border: 0;
            border-radius: 999px;
            padding: 0.35rem 1rem;
            font-weight: 600;
            transition: background 0.2s, transform 0.2s;
        }

        .btn-edit:hover {
            background: var(--copper-deep);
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

        .modal .form-label {
            font-weight: 600;
            color: var(--charcoal);
        }

        .modal .form-control {
            border-radius: 10px;
            border: 1px solid var(--sand-dark);
            background: var(--sand);
        }

        .btn-save {
            background: var(--malachite);
            color: #fff;
            border: 0;
            border-radius: 999px;
            padding: 0.55rem 1.5rem;
            font-weight: 700;
        }

        .btn-save:hover {
            background: var(--malachite-deep);
            color: #fff;
        }
            .modal .form-control[readonly], .modal .form-control:disabled { opacity: .75; cursor: not-allowed; }
    </style>
</head>
<body>

    <!-- Navigation Bar -->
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
                    <li class="nav-item">
                        <a class="nav-link active" href="employee_dashboard.php">Home</a>
                    </li>
                    <li class="nav-item">
                        <a href="logout.php" class="nav-link btn-logout">Logout</a>
                    </li>
                </ul>
            </div>
        </div>
    </nav>

    <!-- Main Content -->
    <div class="container py-5">
        <h2 class="page-title">Personal Profile</h2>
        <p class="page-sub">See your own status and update your email, password or picture.</p>

        <!-- Dashboard Boxes -->
        <div class="row mb-4 g-4">
            <div class="col-md-4">
                <div class="dashboard-box box-active">
                    <h3>Active Employees</h3>
                    <p class="big"><?php echo (int)$activeCount; ?></p>
                    <span class="dashboard-icon">✅</span>
                </div>
            </div>
            <div class="col-md-4">
                <div class="dashboard-box box-disabled">
                    <h3>Disabled/Retired</h3>
                    <p class="big"><?php echo (int)$disabledCount; ?></p>
                    <span class="dashboard-icon">🚫</span>
                </div>
            </div>
            <div class="col-md-4">
                <div class="dashboard-box box-leave">
                    <h3>On Leave</h3>
                    <p class="big"><?php echo (int)$onLeaveCount; ?></p>
                    <span class="dashboard-icon">📅</span>
                </div>
            </div>
        </div>

        <!-- Users Table -->
        <div class="table-card">
            <div class="table-toolbar">
                <h5>My details</h5>
                <input type="text" id="searchBox" class="form-control search-input" placeholder="Search">
            </div>
            <div class="table-responsive">
                <table class="table table-hover" id="usersTable">
                    <thead>
                        <tr>
                            <th>Device User ID</th>
                            <th>Name</th>
                            <th>Email</th>
                            <th>Branch</th>
                            <th>Role</th>
                            <th>Status</th>
                            <th>Action</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($rows as $row) : ?>
                            <?php
                                $statusClass = 'status-active';
                                if ($row['status'] === 'On Leave') {
                                    $statusClass = 'status-leave';
                                } elseif ($row['status'] === 'Resigned/Retired') {
                                    $statusClass = 'status-resigned';
                                }
                            ?>
                            <tr>
                                <td>
                                    <?php if ($row['device_user_id']) : ?>
                                        <span class="id-pill"><?php echo htmlspecialchars($row['device_user_id']); ?></span>
                                    <?php else : ?>
                                        <span class="muted">N/A</span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <?php
                                        $pic = $row['profile_picture'] ?? '';
                                        $hasPic = $pic !== '' && strpos($pic, 'uploads/') === 0 && strpos($pic, '..') === false && is_file(__DIR__ . '/' . $pic);
                                    ?>
                                    <div class="user-cell">
                                        <?php if ($hasPic) : ?>
                                            <img class="avatar-img" src="<?php echo htmlspecialchars($pic); ?>" alt="">
                                        <?php else : ?>
                                            <span class="avatar-empty"></span>
                                        <?php endif; ?>
                                        <?php echo htmlspecialchars($row['name']); ?>
                                    </div>
                                </td>
                                <td class="muted"><?php echo htmlspecialchars($row['email']); ?></td>
                                <td><?php echo htmlspecialchars($row['department']); ?></td>
                                <td>
                                    <span class="badge-role <?php echo ($row['role'] == 'admin') ? 'badge-admin' : 'badge-employee'; ?>">
                                        <?php echo htmlspecialchars(ucfirst($row['role'])); ?>
                                    </span>
                                </td>
                                <td>
                                    <span class="badge-status <?php echo $statusClass; ?>">
                                        <?php echo htmlspecialchars($row['status']); ?>
                                    </span>
                                </td>
                                <td>
                                    <button class="btn btn-edit btn-sm editUserBtn"
                                            data-id="<?php echo (int)$row['id']; ?>"
                                            data-name="<?php echo htmlspecialchars($row['name']); ?>"
                                            data-email="<?php echo htmlspecialchars($row['email']); ?>"
                                            data-department="<?php echo htmlspecialchars($row['department']); ?>"
                                            data-role="<?php echo htmlspecialchars($row['role']); ?>"
                                            data-status="<?php echo htmlspecialchars($row['status']); ?>"
                                            data-picture="<?php echo $hasPic ? htmlspecialchars($pic) : ''; ?>">
                                        Edit
                                    </button>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
            <div class="no-results" id="noResults">No employees match your search.</div>
        </div>
    </div>

<!-- Edit User Modal -->
<div class="modal fade" id="editUserModal" tabindex="-1" aria-labelledby="editUserModalLabel" aria-hidden="true">
    <div class="modal-dialog modal-dialog-centered">
        <div class="modal-content">
            <div class="modal-header">
                <h5 class="modal-title" id="editUserModalLabel">Edit My Details</h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body">
                <form id="editUserForm">
                    <input type="hidden" id="editUserId" name="id">

                    <div class="mb-3">
                        <label for="editName" class="form-label">Name:</label>
                        <input type="text" class="form-control" id="editName" required readonly>
                    </div>

                    <div class="mb-3">
                        <label for="editEmail" class="form-label">Email:</label>
                        <input type="email" class="form-control" id="editEmail" name="email" required>
                    </div>

                    <div class="mb-3">
                        <label for="editDepartment" class="form-label">Branch:</label>
                        <input type="text" class="form-control" id="editDepartment" required readonly>
                    </div>

                    <div class="mb-3">
                        <label for="editRole" class="form-label">Role:</label>
                        <select class="form-control" id="editRole" disabled>
                            <option value="admin">Admin</option>
                            <option value="employee">Employee</option>
                        </select>
                    </div>

                    <div class="mb-3">
                        <label for="editStatus" class="form-label">Status:</label>
                        <select class="form-control" id="editStatus" disabled>
                            <option value="Active">Active</option>
                            <option value="Resigned/Retired">Resigned/Retired</option>
                            <option value="On Leave">On Leave</option>
                        </select>
                    </div>

                    <div class="mb-3">
                        <label for="editPassword" class="form-label">New Password:</label>
                        <input type="password" class="form-control" id="editPassword" name="password" minlength="8" autocomplete="new-password" placeholder="Leave empty to keep the current password">
                    </div>

                    <div class="mb-3">
                        <label class="form-label">Profile Picture:</label>
                        <div class="d-flex align-items-center gap-3">
                            <img id="editPreview" class="edit-preview" alt="" style="display:none">
                            <div id="editPreviewEmpty" class="edit-preview-empty"></div>
                            <div class="flex-grow-1">
                                <input type="file" class="form-control" id="editPicture" name="profile_picture" accept="image/jpeg,image/png,image/webp,image/gif">
                                <div class="form-check mt-2" id="removePicWrap" style="display:none">
                                    <input class="form-check-input" type="checkbox" id="removePicture" name="remove_picture" value="1">
                                    <label class="form-check-label" for="removePicture">Remove current picture</label>
                                </div>
                                <small class="muted">JPG, PNG, WEBP or GIF, max 2 MB</small>
                            </div>
                        </div>
                    </div>

                    <button type="submit" class="btn btn-save">Save Changes</button>
                </form>
            </div>
        </div>
    </div>
</div>


    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
    <script>
$(document).ready(function () {
    // show the picture (or an empty frame) in the edit window
    function showPreview(src) {
        if (src) {
            $("#editPreview").attr("src", src).show();
            $("#editPreviewEmpty").hide();
            $("#removePicWrap").show();
        } else {
            $("#editPreview").hide().attr("src", "");
            $("#editPreviewEmpty").show();
            $("#removePicWrap").hide();
        }
    }

    // preview the newly chosen picture
    $("#editPicture").on("change", function () {
        if (this.files && this.files[0]) {
            if (this.files[0].size > 2 * 1024 * 1024) {
                alert("Picture is too big (maximum 2 MB).");
                $(this).val("");
                return;
            }
            $("#removePicture").prop("checked", false);
            $("#editPreview").attr("src", URL.createObjectURL(this.files[0])).show();
            $("#editPreviewEmpty").hide();
        }
    });

    // Open Edit User Modal and Load Data
    $(".editUserBtn").click(function () {
        let userId = $(this).data("id");

        // Fetch user details from the row
        $("#editUserId").val(userId);
        $("#editName").val($(this).data("name"));
        $("#editEmail").val($(this).data("email"));
        $("#editDepartment").val($(this).data("department"));
        $("#editRole").val($(this).data("role"));
        $("#editStatus").val($(this).data("status"));

        // password / picture fields start clean
        $("#editPassword").val("");
        $("#editPicture").val("");
        $("#removePicture").prop("checked", false);
        showPreview($(this).data("picture") || "");

        // Show the modal
        $("#editUserModal").modal("show");
    });

    // Handle Form Submission
    $("#editUserForm").submit(function (e) {
        e.preventDefault();

        let formData = new FormData(this);   // includes the picture file

        $.ajax({
            url: "update_my_user.php",
            type: "POST",
            data: formData,
            processData: false,
            contentType: false,
            dataType: "json",
            success: function (response) {
                if (response.status === "success") {
                    alert("User updated successfully!");
                    location.reload();
                } else {
                    alert("Error: " + response.message);
                }
            },
            error: function () {
                alert("An error occurred. Please try again.");
            }
        });
    });

    // Live search
    $("#searchBox").on("input", function () {
        var q = $(this).val().toLowerCase();
        var visible = 0;
        $("#usersTable tbody tr").each(function () {
            var match = $(this).text().toLowerCase().indexOf(q) > -1;
            $(this).toggle(match);
            if (match) visible++;
        });
        $("#noResults").toggle(visible === 0);
    });
});
</script>


</body>
</html>
