<?php
session_start();
include 'db.php';

if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $user_id = $_POST['user_id'];
    $name = $_POST['name'];
    $email = $_POST['email'];
    $department = $_POST['department'];

    // Ensure the user can only update their profile or an admin is updating
    if ($_SESSION['user_id'] != $user_id && $_SESSION['role'] != 'admin') {
        echo json_encode(["status" => "error", "message" => "Unauthorized action."]);
        exit;
    }

    // Update user details
    $stmt = $conn->prepare("UPDATE users SET name = ?, email = ?, department = ? WHERE id = ?");
    $stmt->bind_param("sssi", $name, $email, $department, $user_id);

    if ($stmt->execute()) {
        echo json_encode(["status" => "success", "message" => "Profile updated successfully."]);
    } else {
        echo json_encode(["status" => "error", "message" => "Failed to update profile."]);
    }
}
?>
