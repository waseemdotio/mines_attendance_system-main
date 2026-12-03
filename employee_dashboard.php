<?php
session_start();
if (!isset($_SESSION['device_user_id'])) {
    header("Location: login.php");
    exit;
}

// Ensure that only employees access this page
if ($_SESSION['role'] !== 'employee') {
    header("Location: admin_dashboard.php");
    exit;
}

// Include database connection
include 'db.php';

// Get employee name from the database
$device_user_id = $_SESSION['device_user_id'];
$query = "SELECT name FROM users WHERE device_user_id = ?";
$stmt = mysqli_prepare($conn, $query);
mysqli_stmt_bind_param($stmt, "s", $device_user_id);
mysqli_stmt_execute($stmt);
$result = mysqli_stmt_get_result($stmt);
$employee = mysqli_fetch_assoc($result);
$employee_name = $employee['name'] ?? 'Employee';

mysqli_stmt_close($stmt);
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Employee Dashboard</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;700&display=swap" rel="stylesheet">
    <style>
        body {
            font-family: 'Roboto', sans-serif;
            background-color: #f4f7fc;
        }

        .welcome-text {
            text-align: center;
            font-size: 2rem;
            font-weight: bold;
            margin-top: 20px;
            color: #2c3e50;
        }

        .dashboard-box {
            background-color: #fff;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 0.5rem 1rem rgba(0, 0, 0, 0.1);
            text-align: center;
            transition: transform 0.3s ease;
        }

        .dashboard-box:hover {
            transform: scale(1.05);
        }

        .dashboard-box h3 {
            font-size: 1.75rem;
            margin-bottom: 1rem;
            color: #34495e;
        }

        .dashboard-box a {
            text-decoration: none;
            color: #4e47c1;
            display: block;
        }

        .box-profile { background-color: #8e44ad; }
        .box-attendance { background-color: #2ecc71; }
        .box-leaves { background-color: #3498db; }
        .box-absences { background-color: #e74c3c; }

        .dashboard-icon {
            font-size: 2rem;
            margin-bottom: 0.5rem;
        }

        .navbar-nav .nav-item .btn-logout {
            color: white;
            background-color: #dc3545;
            border-color: #dc3545;
        }

        .navbar-nav .nav-item .btn-logout:hover {
            background-color: #c82333;
            border-color: #bd2130;
        }
    </style>
</head>
<body>

    <nav class="navbar navbar-expand-lg navbar-dark bg-dark">
        <div class="container-fluid">
            <a class="navbar-brand" href="employee_dashboard.php">Employee Dashboard</a>
            <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navbarNav">
                <span class="navbar-toggler-icon"></span>
            </button>
            <div class="collapse navbar-collapse" id="navbarNav">
                <ul class="navbar-nav ms-auto">
                    <li class="nav-item">
                        <a class="nav-link active" href="employee_dashboard.php">Home</a>
                    </li>
                    <li class="nav-item">
                        <a href="logout.php" class="nav-link btn btn-danger btn-sm btn-logout">Logout</a>
                    </li>
                </ul>
            </div>
        </div>
    </nav>
    <br><br>
    <div class="container py-5">
        <h2 class="text-center  mb-4 welcome-text">Welcome, <?= htmlspecialchars($employee_name) ?>'s' Dashboard</h2><br><br><br>
        <div class="row justify-content-center">
            <div class="col-md-6 col-lg-4 mb-4">
                <div class="dashboard-box box-profile">
                    <h3>Profile</h3>
                    <a href="employee_profile.php" class="btn btn-light btn-block">View Profile</a>
                </div>
            </div>
            <div class="col-md-6 col-lg-4 mb-4">
                <div class="dashboard-box box-attendance">
                    <h3>Check Attendance</h3>
                    <a href="check_attendance.php" class="btn btn-light btn-block">View Attendance</a>
                </div>
            </div>
            <div class="col-md-6 col-lg-4 mb-4">
                <div class="dashboard-box box-leaves">
                    <h3>Check Leaves</h3>
                    <a href="employee_leaves.php" class="btn btn-light btn-block">View Leaves</a>
                </div>
            </div>
            <div class="col-md-6 col-lg-4 mb-4">
                <div class="dashboard-box box-absences">
                    <h3>Check Absences</h3>
                    <a href="check_absences.php" class="btn btn-light btn-block">View Absences</a>
                </div>
            </div>
        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
