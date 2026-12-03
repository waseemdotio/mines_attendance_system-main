<?php
session_start();
header('Content-Type: application/json; charset=utf-8');
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

function reply($status, $message) {
    echo json_encode(['status' => $status, 'message' => $message]);
    exit;
}

try {
    // Admin login ya leaves_record.php ke QR link se bana hua qr_access session, dono allowed hain.
    $isAdmin  = isset($_SESSION['device_user_id']) && ($_SESSION['role'] ?? '') === 'admin';
    $qrAccess = !empty($_SESSION['qr_access']);
    if (!$isAdmin && !$qrAccess) {
        reply('error', 'Unauthorized access. Please login again.');
    }
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') reply('error', 'Invalid request method.');

    require 'db.php';

    $employee_id = filter_var($_POST['employee_id'] ?? null, FILTER_VALIDATE_INT);
    $start_date = trim($_POST['start_date'] ?? '');
    $end_date = trim($_POST['end_date'] ?? '');
    $description = trim($_POST['description'] ?? '');

    if (!$employee_id || !$start_date || !$end_date || $description === '') {
        reply('error', 'Please fill all fields and select an employee from suggestions.');
    }

    $sd = DateTime::createFromFormat('!Y-m-d', $start_date);
    $ed = DateTime::createFromFormat('!Y-m-d', $end_date);
    if (!$sd || !$ed || $sd->format('Y-m-d') !== $start_date || $ed->format('Y-m-d') !== $end_date || $end_date < $start_date) {
        reply('error', 'Please enter valid leave dates.');
    }

    // Employee must exist in users table.
    $stmt = $conn->prepare('SELECT device_user_id FROM users WHERE device_user_id = ? LIMIT 1');
    $stmt->bind_param('i', $employee_id);
    $stmt->execute();
    $user = $stmt->get_result()->fetch_assoc();
    $stmt->close();
    if (!$user) reply('error', 'Employee not found in users table.');
    $device_user_id = (int)$user['device_user_id'];

    // Prevent overlapping leave requests.
    $check = $conn->prepare('SELECT id FROM leaves_record WHERE device_user_id = ? AND start_date <= ? AND end_date >= ? LIMIT 1');
    $check->bind_param('iss', $device_user_id, $end_date, $start_date);
    $check->execute();
    $duplicate = $check->get_result()->fetch_assoc();
    $check->close();
    if ($duplicate) reply('error', 'This employee already has a leave record overlapping these dates.');

    // Do not add leave if attendance exists in the selected period.
    $attendance = $conn->prepare('SELECT COUNT(*) AS total FROM attendance WHERE device_user_id = ? AND `date` BETWEEN ? AND ?');
    $attendance->bind_param('iss', $device_user_id, $start_date, $end_date);
    $attendance->execute();
    $attCount = (int)$attendance->get_result()->fetch_assoc()['total'];
    $attendance->close();
    if ($attCount > 0) reply('error', 'Employee has attendance on selected date(s). Leave cannot be added.');

    $proof_image = '';
    if (isset($_FILES['proof_image']) && $_FILES['proof_image']['error'] !== UPLOAD_ERR_NO_FILE) {
        if ($_FILES['proof_image']['error'] !== UPLOAD_ERR_OK) reply('error', 'Proof upload failed. Please try again.');
        if ($_FILES['proof_image']['size'] > 5 * 1024 * 1024) reply('error', 'Proof image must be 5 MB or smaller.');
        if (!is_uploaded_file($_FILES['proof_image']['tmp_name'])) reply('error', 'Invalid uploaded file.');
        $finfo = new finfo(FILEINFO_MIME_TYPE);
        $mime = $finfo->file($_FILES['proof_image']['tmp_name']);
        $allowed = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp'];
        if (!isset($allowed[$mime])) reply('error', 'Proof must be JPG, PNG or WEBP.');
        $dir = __DIR__ . '/uploads/';
        if (!is_dir($dir) && !mkdir($dir, 0755, true)) reply('error', 'Could not create uploads folder.');
        $proof_image = bin2hex(random_bytes(12)) . '.' . $allowed[$mime];
        if (!move_uploaded_file($_FILES['proof_image']['tmp_name'], $dir . $proof_image)) reply('error', 'Could not save proof image.');
    }

    // Newly submitted requests are pending; posting is synchronized only
    // when a leave record's status is approved, rejected, or completed.
    $status = 'pending';
    $conn->begin_transaction();
    try {
        $insert = $conn->prepare('INSERT INTO leaves_record (device_user_id, start_date, end_date, description, proof_image, status) VALUES (?, ?, ?, ?, ?, ?)');
        $insert->bind_param('isssss', $device_user_id, $start_date, $end_date, $description, $proof_image, $status);
        $insert->execute();
        $insert->close();

        // Pending status does not overwrite the employee's posting.
        $conn->commit();
    } catch (Throwable $inner) {
        $conn->rollback();
        throw $inner;
    }

    reply('success', 'Leave record saved successfully as pending. Posting in user1 will be updated when the status is changed.');
} catch (Throwable $e) {
    error_log('add_leave.php error: ' . $e->getMessage());
    reply('error', 'Database/server error: ' . $e->getMessage());
}
?>
