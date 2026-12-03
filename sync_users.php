<?php
session_start();
include 'db.php';
include('ZKLib.php'); 
require_once 'vendor/autoload.php'; 

// Ensure only admins can trigger sync
if (!isset($_SESSION['device_user_id']) || $_SESSION['role'] !== 'admin') {
    die("Unauthorized Access!");
}

// UFace 800 Connection Details
$ip = "192.168.1.250"; 
$port = 4370;

// Initialize ZKLib
$zk = new ZKLib($ip, $port);
$ret = $zk->connect();

if (!$ret) {
    die("Error: Unable to connect to the device!");
}

// Fetch users from the device
$users = $zk->getUser();

if (empty($users)) {
    die("No users found on the device.");
}

$added = 0;
$updated = 0;
$skipped = 0;

foreach ($users as $user) {
    if (!isset($user['userid']) || !isset($user['name']) || !isset($user['role'])) {
        continue; 
    }

    $deviceUserID = trim($user['userid']);
    $name = trim($user['name']);
    $role = ($user['role'] == 14) ? 'admin' : 'user';

    if (empty($deviceUserID)) {
        continue;
    }

    $checkSql = "SELECT name, role FROM device_users WHERE device_user_id = ?";
    $stmt = $conn->prepare($checkSql);
    $stmt->bind_param("s", $deviceUserID);
    $stmt->execute();
    $stmt->store_result();
    $stmt->bind_result($dbName, $dbRole);

    if ($stmt->fetch()) {
        if ($dbName !== $name || $dbRole !== $role) {
            $updateSql = "UPDATE device_users SET name = ?, role = ? WHERE device_user_id = ?";
            $stmt = $conn->prepare($updateSql);
            $stmt->bind_param("sss", $name, $role, $deviceUserID);
            $stmt->execute();
            $updated++;
        } else {
            $skipped++;
        }
    } else {
        $insertSql = "INSERT INTO device_users (device_user_id, name, role) VALUES (?, ?, ?)";
        $stmt = $conn->prepare($insertSql);
        $stmt->bind_param("sss", $deviceUserID, $name, $role);
        $stmt->execute();
        $added++;
    }
}

$zk->disconnect();
echo "Sync completed! Added: $added, Updated: $updated, Skipped: $skipped.";
?>
