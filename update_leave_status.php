<?php
session_start();
include 'db.php';
header('Content-Type: application/json');
if (!isset($_SESSION['device_user_id']) || ($_SESSION['role'] ?? '') !== 'admin') { echo json_encode(['status'=>'error','message'=>'Unauthorized']); exit; }
$id = filter_input(INPUT_POST, 'id', FILTER_VALIDATE_INT);
$new = $_POST['status'] ?? '';
$allowed = ['pending','approved','rejected','completed'];
if (!$id || !in_array($new,$allowed,true)) { echo json_encode(['status'=>'error','message'=>'Invalid leave/status']); exit; }
$stmt=$conn->prepare("UPDATE leaves_record SET status=? WHERE id=?");
$stmt->bind_param('si',$new,$id);
if ($stmt->execute() && $stmt->affected_rows>=0) echo json_encode(['status'=>'success','message'=>'Status updated']);
else echo json_encode(['status'=>'error','message'=>'Status update failed']);
$stmt->close();
?>
