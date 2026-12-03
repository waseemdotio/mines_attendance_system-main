<?php
session_start();
include 'db.php';

$device_user_id = $_SESSION['device_user_id'];
$start_date = $_POST['start_date'];
$end_date = $_POST['end_date'];
$description = $_POST['description'];
$proof_image = $_FILES['proof_image']['name'];

// Check if leave for the same date exists
$query = "SELECT * FROM leaves_record WHERE device_user_id = ? AND start_date = ?";
$stmt = $conn->prepare($query);
$stmt->bind_param("is", $device_user_id, $start_date);
$stmt->execute();
$result = $stmt->get_result();

if ($result->num_rows > 0) {
    echo "Error: You have already applied for leave on this date.";
    exit();
}

// Upload proof image if provided
$proof_path = NULL;
if (!empty($proof_image)) {
    $proof_path = basename($proof_image);
    move_uploaded_file($_FILES['proof_image']['tmp_name'], "uploads/" . $proof_path);
}

// Insert leave request
$query = "INSERT INTO leaves_record (device_user_id, start_date, end_date, description, proof_image, status) 
          VALUES (?, ?, ?, ?, ?, 'pending')";
$stmt = $conn->prepare($query);
$stmt->bind_param("issss", $device_user_id, $start_date, $end_date, $description, $proof_path);

if ($stmt->execute()) {
    echo "Success: Leave request submitted!";
} else {
    echo "Error: Unable to submit leave request.";
}
?>
