<?php
session_start();
include 'db.php';

if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $user_id = $_POST['user_id'];

    // Handle Profile Picture Upload
    if (!empty($_FILES["profile_picture"]["name"])) {
        $target_dir = "uploads/";
        $profile_image = time() . "_" . basename($_FILES["profile_picture"]["name"]);
        $target_file = $target_dir . $profile_image;

        if (move_uploaded_file($_FILES["profile_picture"]["tmp_name"], $target_file)) {
            $stmt = $conn->prepare("UPDATE users SET profile_picture = ? WHERE id = ?");
            $stmt->bind_param("si", $profile_image, $user_id);
            if ($stmt->execute()) {
                echo "Profile picture updated successfully!";
            } else {
                echo "Error updating profile picture.";
            }
        } else {
            echo "Failed to upload image.";
        }
    } else {
        echo "No file selected.";
    }
}
?>
