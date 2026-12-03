<?php
session_start();
include 'db.php';

// Check if the user is an admin
if (!isset($_SESSION['device_user_id']) || $_SESSION['role'] !== 'admin') {
    echo json_encode(["status" => "error", "message" => "Unauthorized"]);
    exit;
}

// Validate POST data
if (!isset($_POST['id'], $_POST['name'], $_POST['email'], $_POST['department'], $_POST['role'], $_POST['status'])) {
    echo json_encode(["status" => "error", "message" => "Invalid request"]);
    exit;
}

$id = intval($_POST['id']);
$name = $conn->real_escape_string($_POST['name']);
$email = $conn->real_escape_string($_POST['email']);
$department = $conn->real_escape_string($_POST['department']);
$role = $conn->real_escape_string($_POST['role']);
$status = $conn->real_escape_string($_POST['status']);

// Validate role and status
$valid_roles = ['admin', 'employee'];
$valid_statuses = ['Active', 'Resigned/Retired', 'On Leave'];

if (!in_array($role, $valid_roles) || !in_array($status, $valid_statuses)) {
    echo json_encode(["status" => "error", "message" => "Invalid role or status"]);
    exit;
}

// Update user details
$sql = "UPDATE users SET name = '$name', email = '$email', department = '$department', role = '$role', status = '$status' WHERE id = $id";
if ($conn->query($sql) === TRUE) {
    echo json_encode(["status" => "success", "message" => "User updated successfully"]);
} else {
    echo json_encode(["status" => "error", "message" => "Error updating user: " . $conn->error]);
}

$conn->close();
?>
