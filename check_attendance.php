<?php
session_start();
// echo "<pre>Session device_user_id: "; var_dump($_SESSION['device_user_id']); echo "</pre>"; // ADD THIS LINE
include 'db.php';

if (!isset($_SESSION['device_user_id'])) {
    header("Location: login.php");
    exit;
}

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

$query_present = "SELECT date FROM attendance WHERE device_user_id = ? AND date BETWEEN ? AND ?";
$stmt_present = mysqli_prepare($conn, $query_present);
mysqli_stmt_bind_param($stmt_present, "sss", $device_user_id, $first_day, $last_day);
mysqli_stmt_execute($stmt_present);
$result_present = mysqli_stmt_get_result($stmt_present);
$present_dates = [];
while ($row_present = mysqli_fetch_assoc($result_present)) {
    $present_dates[] = $row_present['date'];
}
mysqli_stmt_close($stmt_present);
$total_present = count($present_dates);


$query = "SELECT SUM(DATEDIFF(end_date, start_date) + 1) AS total_leave FROM leaves_record WHERE device_user_id = ? AND status = 'approved' AND (start_date BETWEEN ? AND ? OR end_date BETWEEN ? AND ?)";
$stmt = mysqli_prepare($conn, $query);
mysqli_stmt_bind_param($stmt, "sssss", $device_user_id, $first_day, $last_day, $first_day, $last_day);
mysqli_stmt_execute($stmt);
$result = mysqli_stmt_get_result($stmt);
$total_leave_data = mysqli_fetch_assoc($result); // Changed variable name to avoid overwriting
$total_leave = $total_leave_data['total_leave'] ?? 0;

$holidays = 0;
$total_absent = max(0, $total_days - ($total_present + $total_leave));

// // --- DEBUGGING OUTPUT ---
// echo "<pre>";
// echo "<h3>Debugging Information:</h3>";
// echo "<strong>First Day:</strong> " . $first_day . "<br>";
// echo "<strong>Last Day:</strong> " . $last_day . "<br>";
// echo "<strong>Working Days Array:</strong><br>";
// var_dump($working_days_array);
// echo "<br><strong>Present Dates Array:</strong><br>";
// var_dump($present_dates);
// echo "<br><strong>Approved Leave Dates Array:</strong><br>";
// var_dump($approved_leave_dates);
// echo "<br><strong>Total Working Days:</strong> " . $total_days . "<br>";
// echo "<strong>Total Present Days:</strong> " . $total_present . "<br>";
// echo "<strong>Total Leave Days (from DB):</strong> " . $total_leave . "<br>";
// echo "<strong>Total Absent Days (calculated):</strong> " . $total_absent . "<br>";
// echo "</pre>";
// // --- END DEBUGGING OUTPUT ---
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Check Attendance</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;700&display=swap" rel="stylesheet">
    <style>
        body {
            font-family: 'Roboto', sans-serif;
            background-color: #f4f7fc;
        }

        .summary-box {
            background-color: #fff;
            padding: 20px;
            border-radius: 10px;
            box-shadow: 0 0.5rem 1rem rgba(0, 0, 0, 0.1);
            text-align: center;
        }

        .summary-box h3 {
            font-size: 1.5rem;
            margin-bottom: 1rem;
            color: #34495e;
        }

        .summary-present { background-color: #2ecc71; color: #fff; }
        .summary-leave { background-color: #f39c12; color: #fff; }
        .summary-absent { background-color: #e74c3c; color: #fff; }

        .navbar .btn-logout {
            color: white;
            background-color: #dc3545;
        }

        .navbar .btn-logout:hover {
            background-color: #c82333;
        }

        .table {
            background-color: #fff;
            border-radius: 10px;
            overflow: hidden;
        }

        .absent-row {
            background-color: #ffebee !important; /* Light red for absent rows */
        }
        .leave-row {
            background-color: #fff9c4 !important; /* Light yellow for leave rows */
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
                    <li class="nav-item"><a class="nav-link" href="employee_dashboard.php">Home</a></li>
                    <li class="nav-item"><a href="logout.php" class="nav-link btn btn-danger btn-sm btn-logout">Logout</a></li>
                </ul>
            </div>
        </div>
    </nav>

    <div class="container py-5">
        <h2 class="text-center mb-4">Attendance Summary</h2>

        <div class="row text-center mb-4">
            <div class="col-md-4">
                <div class="summary-box summary-present">
                    <h3>Present</h3>
                    <p><?= $total_present ?></p>
                </div>
            </div>
            <div class="col-md-4">
                <div class="summary-box summary-leave">
                    <h3>Leave</h3>
                    <p><?= $total_leave ?></p>
                </div>
            </div>
            <div class="col-md-4">
                <div class="summary-box summary-absent">
                    <h3>Absent</h3>
                    <p><?= $total_absent ?></p>
                </div>
            </div>
        </div>

        <form method="GET" class="mb-4">
            <div class="row">
                <div class="col-md-4">
                    <label>Filter by Month:</label>
                    <input type="month" name="month" class="form-control" value="<?= $filter_month ?>">
                </div>
                <div class="col-md-3">
                    <label>Start Date:</label>
                    <input type="date" name="start_date" class="form-control" value="<?= $start_date ?>">
                </div>
                <div class="col-md-3">
                    <label>End Date:</label>
                    <input type="date" name="end_date" class="form-control" value="<?= $end_date ?>">
                </div>
                <div class="col-md-2 d-flex align-items-end">
                    <button type="submit" class="btn btn-primary w-100">Search</button>
                </div>
            </div>
        </form>

        <table class="table table-bordered text-center">
            <thead class="table-dark">
                <tr>
                    <th>Date</th>
                    <th>Time</th>
                </tr>
            </thead>
            <tbody>
                <?php
                foreach ($working_days_array as $working_day):
                    $is_present = in_array($working_day, $present_dates);
                    $is_leave = in_array($working_day, $approved_leave_dates); // Check if it's a leave day
                    $attendance_time = '';
                    $row_class = ''; // Initialize row class

                    if ($is_present) {
                        $query_time = "SELECT time FROM attendance WHERE device_user_id = ? AND date = ?";
                        $stmt_time = mysqli_prepare($conn, $query_time);
                        mysqli_stmt_bind_param($stmt_time, "ss", $device_user_id, $working_day);
                        mysqli_stmt_execute($stmt_time);
                        $result_time = mysqli_stmt_get_result($stmt_time);
                        $attendance_time_data = mysqli_fetch_assoc($result_time);
                        $attendance_time = $attendance_time_data['time'] ?? 'N/A';
                        mysqli_stmt_close($stmt_time);
                    } elseif ($is_leave) { // If not present, check if it's leave
                        $attendance_time = 'Leave';
                        $row_class = 'leave-row'; // Apply leave row style
                    } else {
                        $attendance_time = 'Absent';
                        $row_class = 'absent-row'; // Apply absent row style
                    }
                    ?>
                    <tr class="<?= $row_class ?>">
                        <td><?= $working_day ?></td>
                        <td><?= $attendance_time ?></td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>