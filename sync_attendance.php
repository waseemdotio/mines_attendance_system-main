<?php
session_start();
include 'db.php';
include('ZKLib.php'); // Ensure this is correctly included

// Ensure only admins can sync attendance
if (!isset($_SESSION['device_user_id']) || $_SESSION['role'] !== 'admin') {
    die("Unauthorized Access!");
}

// Device Connection Details
$ip = "192.168.1.250"; // Replace with actual device IP
$port = 4370;

// Initialize ZKLib and connect to the device
$zk = new ZKLib($ip, $port);
$ret = $zk->connect();

if (!$ret) {
    die("Error: Unable to connect to the device!");
}

// Fetch attendance logs
$attendanceLogs = $zk->getAttendance();

// Check if logs are available
if (empty($attendanceLogs)) {
    die("No attendance records found on the device.");
}

$added = 0;
$skipped = 0;
$invalid = 0;

foreach ($attendanceLogs as $record) {
    // Extract necessary fields from the array
    $uid = $record['uid'] ?? null; // Unique record ID
    $deviceUserID = $record['id'] ?? null; // Device user ID
    $state = $record['state'] ?? null; // Mode of attendance
    $timestamp = $record['timestamp'] ?? null; // Full timestamp
    $type = $record['type'] ?? null; // 1 = Check-in, 0 = Check-out

    // Ensure necessary fields exist
    if (!$uid || !$deviceUserID || !$timestamp || $type === null) {
        $skipped++;
        continue;
    }

    // Convert timestamp into separate date and time
    $date = date("Y-m-d", strtotime($timestamp));
    $time = date("H:i:s", strtotime($timestamp));

    // Skip records with a wrong date (machine clock error, e.g. year 2000, or a future date)
    if ($date < '2020-01-01' || $date > date('Y-m-d')) {
        $invalid++;
        continue;
    }

    // Check if the record already exists
    $checkSql = "SELECT id FROM attendance WHERE uid = ? AND device_user_id = ? AND date = ? AND time = ? AND type = ?";
    $stmt = $conn->prepare($checkSql);
    $stmt->bind_param("sssss", $uid, $deviceUserID, $date, $time, $type);
    $stmt->execute();
    $stmt->store_result();

    if ($stmt->num_rows > 0) {
        $skipped++;
    } else {
        // Insert new attendance record
        $insertSql = "INSERT IGNORE INTO attendance (uid, device_user_id, state, date, time, type) VALUES (?, ?, ?, ?, ?, ?)";
        $stmt = $conn->prepare($insertSql);
        $stmt->bind_param("ssssss", $uid, $deviceUserID, $state, $date, $time, $type);
        $stmt->execute();
        $added++;
    }
}

// Disconnect from the device
$zk->disconnect();

echo "Sync completed! Added: $added, Skipped: $skipped, Wrong-date records ignored: $invalid.";
?>
