<?php
session_start();
include 'db.php';
if (!isset($_SESSION['device_user_id']) || ($_SESSION['role'] ?? '') !== 'admin') { http_response_code(403); exit; }
$q = trim($_POST['query'] ?? '');
if (strlen($q) < 2) exit;
$stmt = $conn->prepare("SELECT device_user_id, name FROM users WHERE name LIKE ? OR CAST(device_user_id AS CHAR) LIKE ? ORDER BY name LIMIT 15");
$like = "%".$q."%";
$stmt->bind_param("ss", $like, $like);
$stmt->execute();
$res = $stmt->get_result();
while ($r = $res->fetch_assoc()) {
    echo '<button type="button" class="list-group-item list-group-item-action suggestion-item" data-id="'.htmlspecialchars((string)$r['device_user_id'], ENT_QUOTES).'">'.htmlspecialchars($r['name'],ENT_QUOTES).' ('.htmlspecialchars((string)$r['device_user_id'],ENT_QUOTES).')</button>';
}
$stmt->close();
?>
