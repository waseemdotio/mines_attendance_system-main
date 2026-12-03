<?php
session_start();
include 'db.php';

// Get logged-in employee's ID
$device_user_id = $_SESSION['device_user_id']; 
$current_year = date("Y");

// Fetch total verified leaves for the current year
$query = "SELECT COUNT(*) AS total_verified FROM leaves_record 
          WHERE device_user_id = ? AND status = 'approved' AND YEAR(start_date) = ?";
$stmt = $conn->prepare($query);
$stmt->bind_param("ii", $device_user_id, $current_year);
$stmt->execute();
$result = $stmt->get_result();
$row = $result->fetch_assoc();
$total_verified = $row['total_verified'] ?? 0;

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
    <title>Employee Leave</title>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css">
    <script src="https://code.jquery.com/jquery-3.6.0.min.js"></script>
    <style>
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
    <div class="container mt-5">
        <h2 class="text-center">Employee Leave Records</h2>

        <div class="row my-4">
            <div class="col-md-6">
                <div class="card text-center bg-warning text-dark p-3">
                    <h4>Total Verified Leaves</h4>
                    <h3><?php echo $total_verified; ?></h3>
                </div>
            </div>
            <div class="col-md-6">
                <div class="card text-center bg-info text-white p-3">
                    <h4>Add Leave Record</h4>
                    <button class="btn btn-light mt-2" data-bs-toggle="modal" data-bs-target="#leaveModal">Add Leave</button>
                </div>
            </div>
        </div>

        <!-- Leave Table -->
        <div class="card">
            <div class="card-body">
                <table class="table table-bordered">
                    <thead class="table-primary">
                        <tr>
                            <th>Start Date</th>
                            <th>End Date</th>
                            <th>Description</th>
                            <th>Proof</th>
                            <th>Status</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php while ($row = $leave_records->fetch_assoc()) { ?>
                            <tr>
                                <td><?php echo $row['start_date']; ?></td>
                                <td><?php echo $row['end_date']; ?></td>
                                <td><?php echo $row['description']; ?></td>
                                <td>
                                    <?php if ($row['proof_image']) { ?>
                                        <a href="uploads/<?php echo $row['proof_image']; ?>" target="_blank">View</a>
                                    <?php } else { echo "No Proof"; } ?>
                                </td>
                                <td><?php echo ucfirst($row['status']); ?></td>
                            </tr>
                        <?php } ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <!-- Leave Request Modal -->
    <div class="modal fade" id="leaveModal" tabindex="-1" aria-labelledby="leaveModalLabel" aria-hidden="true">
        <div class="modal-dialog">
            <div class="modal-content">
                <div class="modal-header">
                    <h5 class="modal-title">Apply for Leave</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body">
                    <form id="leaveForm">
                        <div class="mb-3">
                            <label for="start_date" class="form-label">Start Date</label>
                            <input type="date" class="form-control" name="start_date" required>
                        </div>
                        <div class="mb-3">
                            <label for="end_date" class="form-label">End Date</label>
                            <input type="date" class="form-control" name="end_date" required>
                        </div>
                        <div class="mb-3">
                            <label for="description" class="form-label">Description</label>
                            <textarea class="form-control" name="description" required></textarea>
                        </div>
                        <div class="mb-3">
                            <label for="proof_image" class="form-label">Proof </label>
                            <input type="file" class="form-control" name="proof_image">
                        </div>
                        <button type="submit" class="btn btn-primary">Submit</button>
                    </form>
                </div>
            </div>
        </div>
    </div>

    <script>
        $("#leaveForm").submit(function(e) {
            e.preventDefault();
            var formData = new FormData(this);

            $.ajax({
                url: "process_leave.php",
                type: "POST",
                data: formData,
                contentType: false,
                processData: false,
                success: function(response) {
                    alert(response);
                    location.reload();
                }
            });
        });
    </script>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
