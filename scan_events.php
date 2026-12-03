<?php
// scan_events.php - tells the computer's open page which employee card was scanned last
session_start();
include 'qr_config.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

if (!isset($_SESSION['device_user_id']) || ($_SESSION['role'] ?? '') !== 'admin') {
    http_response_code(403);
    echo json_encode(['seq' => 0, 'id' => '']);
    exit;
}

$d = qr_last_scan();
echo json_encode(['seq' => (int)$d['seq'], 'id' => (string)$d['id']]);
