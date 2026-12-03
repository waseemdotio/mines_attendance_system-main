<?php
session_start();
include 'db.php';

if (!isset($_SESSION['device_user_id'])) {
    header("Location: login.php");
    exit;
}

$user_id = $_SESSION['device_user_id'];

// Fetch user data
$stmt = $conn->prepare("SELECT name, email, department, profile_picture FROM users WHERE device_user_id = ?");
$stmt->bind_param("i", $user_id);
$stmt->execute();
$user = $stmt->get_result()->fetch_assoc();

// Handle Profile Update
if ($_SERVER["REQUEST_METHOD"] == "POST" && isset($_POST["update_profile"])) {
    $name = $_POST["name"];
    $email = $_POST["email"];
    $department = $_POST["department"];

    $stmt = $conn->prepare("UPDATE users SET name = ?, email = ?, department = ? WHERE device_user_id = ?");
    $stmt->bind_param("sssi", $name, $email, $department, $user_id);
    $stmt->execute();
    
    // Update the displayed user details
    $user["name"] = $name;
    $user["email"] = $email;
    $user["department"] = $department;
}

// Handle Password Update
if ($_SERVER["REQUEST_METHOD"] == "POST" && isset($_POST["update_password"])) {
    $new_password = password_hash($_POST["new_password"], PASSWORD_BCRYPT);
    $stmt = $conn->prepare("UPDATE users SET password = ? WHERE device_user_id = ?");
    $stmt->bind_param("si", $new_password, $user_id);
    $stmt->execute();
    $password_updated = true;
}

// Handle Profile Picture Upload
if ($_SERVER["REQUEST_METHOD"] == "POST" && isset($_FILES["profile_picture"])) {
    $target_dir = "uploads/";
    $profile_picture = time() . "_" . basename($_FILES["profile_picture"]["name"]);
    $target_file = $target_dir . $profile_picture;

    if (move_uploaded_file($_FILES["profile_picture"]["tmp_name"], $target_file)) {
        $stmt = $conn->prepare("UPDATE users SET profile_picture = ? WHERE device_user_id = ?");
        $stmt->bind_param("si", $profile_picture, $user_id);
        $stmt->execute();
        $user["profile_picture"] = $profile_picture;
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Employee Profile</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <script src="https://code.jquery.com/jquery-3.6.0.min.js"></script>
    <style>
        body {
            font-family: 'Poppins', sans-serif;
            background-color: #f8f9fa;
        }
        .profile-container {
            max-width: 700px;
            margin: 30px auto;
            background: #fff;
            border-radius: 10px;
            padding: 30px;
            box-shadow: 0 4px 10px rgba(0, 0, 0, 0.1);
        }
        .profile-pic {
            width: 130px;
            height: 130px;
            border-radius: 50%;
            object-fit: cover;
            border: 4px solid #007bff;
            transition: transform 0.2s ease-in-out;
        }
        .profile-pic:hover {
            transform: scale(1.1);
        }
        .btn-save {
            background-color: #007bff;
            color: white;
            width: 100%;
        }
        .btn-save:hover {
            background-color: #0056b3;
        }
    </style>
</head>
<body>

    <!-- Navbar -->
    <nav class="navbar navbar-expand-lg navbar-dark bg-dark">
        <div class="container">
            <a class="navbar-brand" href="admin_dashboard.php">Dashboard</a>
            <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navbarNav">
                <span class="navbar-toggler-icon"></span>
            </button>
            <div class="collapse navbar-collapse" id="navbarNav">
                <ul class="navbar-nav ms-auto">
                    <li class="nav-item"><a class="nav-link active" href="employee_profile.php">Profile</a></li>
                    <li class="nav-item"><a href="logout.php" class="nav-link btn btn-danger btn-sm">Logout</a></li>
                </ul>
            </div>
        </div>
    </nav>

    <!-- Profile Section -->
    <div class="profile-container">
        <div class="text-center">
            <img src="uploads/<?php echo $user['profile_picture'] ?: 'default.png'; ?>" class="profile-pic" id="profilePreview">
            <form method="POST" enctype="multipart/form-data" class="mt-3">
                <input type="file" name="profile_picture" id="profilePicture" class="form-control" accept="image/*">
                <button type="submit" class="btn btn-primary mt-2">Update Profile Picture</button>
            </form>
        </div>

        <hr>

        <!-- Edit Profile Form -->
        <h4 class="text-center">My Profile</h4>
        <form method="POST">
            <div class="mb-3">
                <label class="form-label">Name</label>
                <input type="text" class="form-control" name="name" value="<?php echo htmlspecialchars($user['name']); ?>" required>
            </div>
            <div class="mb-3">
                <label class="form-label">Email</label>
                <input type="email" class="form-control" name="email" value="<?php echo htmlspecialchars($user['email']); ?>" required>
            </div>
            <div class="mb-3">
                <label class="form-label">Department</label>
                <input type="text" class="form-control" name="department" value="<?php echo htmlspecialchars($user['department']); ?>" required>
            </div>
            <button type="submit" name="update_profile" class="btn btn-save">Save Changes</button>
        </form>

        <hr>

        <!-- Password Update Form -->
        <h5>Change Password</h5>
        <form method="POST">
            <div class="mb-3">
                <label class="form-label">New Password</label>
                <input type="password" class="form-control" name="new_password" required>
            </div>
            <button type="submit" name="update_password" class="btn btn-warning w-100">Update Password</button>
        </form>
        <?php if (isset($password_updated)): ?>
            <p class="text-success mt-2">Password updated successfully.</p>
        <?php endif; ?>
    </div>

    <script>
        $("#profilePicture").change(function () {
            var input = this;
            if (input.files && input.files[0]) {
                var reader = new FileReader();
                reader.onload = function (e) {
                    $("#profilePreview").attr("src", e.target.result);
                };
                reader.readAsDataURL(input.files[0]);
            }
        });
    </script>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
