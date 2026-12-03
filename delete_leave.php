<?php
session_start();
include 'db.php';

// Ensure the request is POST and contains an ID
if ($_SERVER["REQUEST_METHOD"] === "POST" && isset($_POST['id'])) {
    $leave_id = intval($_POST['id']); // Convert to integer for security

    // Delete leave record from database
    $sql = "DELETE FROM leaves_record WHERE id = ?";
    $stmt = $conn->prepare($sql);
    $stmt->bind_param("i", $leave_id);

    if ($stmt->execute()) {
        echo json_encode(["status" => "success", "message" => "Leave deleted successfully"]);
    } else {
        echo json_encode(["status" => "error", "message" => "Failed to delete leave"]);
    }

    $stmt->close();
} else {
    echo json_encode(["status" => "error", "message" => "Invalid request"]);
}

$conn->close();
?>
