<?php
// update_user.php - edits a user: details, optional new password, optional new profile picture
session_start();
include 'db.php';
header('Content-Type: application/json; charset=utf-8');

function fail($msg) { echo json_encode(["status" => "error", "message" => $msg]); exit; }

// Only admins
if (!isset($_SESSION['device_user_id']) || ($_SESSION['role'] ?? '') !== 'admin') {
    fail("Unauthorized");
}

if (!isset($_POST['id'], $_POST['name'], $_POST['email'], $_POST['department'], $_POST['role'], $_POST['status'])) {
    fail("Invalid request");
}

$id         = intval($_POST['id']);
$name       = trim($_POST['name']);
$email      = trim($_POST['email']);
$department = trim($_POST['department']);
$role       = $_POST['role'];
$status     = $_POST['status'];
$password   = (string)($_POST['password'] ?? '');       // optional: empty = keep the old password
$removePic  = !empty($_POST['remove_picture']);

if ($name === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) { fail("Valid name and email are required"); }
if (!in_array($role, ['admin', 'employee'], true) || !in_array($status, ['Active', 'Resigned/Retired', 'On Leave'], true)) {
    fail("Invalid role or status");
}
if ($password !== '' && strlen($password) < 6) { fail("Password must be at least 6 characters"); }

// current row (for the old picture)
$st = $conn->prepare("SELECT profile_picture FROM users WHERE id = ?");
$st->bind_param('i', $id);
$st->execute();
$st->bind_result($oldPic);
if (!$st->fetch()) { $st->close(); fail("User not found"); }
$st->close();

// email must not belong to somebody else
$st = $conn->prepare("SELECT id FROM users WHERE email = ? AND id <> ? LIMIT 1");
$st->bind_param('si', $email, $id);
$st->execute();
$st->store_result();
if ($st->num_rows > 0) { $st->close(); fail("This email is already used by another user"); }
$st->close();

// ---- profile picture ----
$newPicPath = null;                       // null = leave as it is
$uploadDirRel = 'uploads/profile_pictures/';
$uploadDirAbs = __DIR__ . '/' . $uploadDirRel;

if (isset($_FILES['profile_picture']) && $_FILES['profile_picture']['error'] !== UPLOAD_ERR_NO_FILE) {
    $f = $_FILES['profile_picture'];
    if ($f['error'] !== UPLOAD_ERR_OK)  { fail("Picture upload failed (error code " . (int)$f['error'] . ")"); }
    if ($f['size'] > 2 * 1024 * 1024)   { fail("Picture is too big (maximum 2 MB)"); }

    $mime = (new finfo(FILEINFO_MIME_TYPE))->file($f['tmp_name']);
    $allowed = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp', 'image/gif' => 'gif'];
    if (!isset($allowed[$mime]) || @getimagesize($f['tmp_name']) === false) {
        fail("Only JPG, PNG, WEBP or GIF pictures are allowed");
    }
    if (!is_dir($uploadDirAbs) && !mkdir($uploadDirAbs, 0755, true)) { fail("Could not create the uploads folder"); }

    $fileName = 'user_' . $id . '_' . bin2hex(random_bytes(8)) . '.' . $allowed[$mime];
    if (!move_uploaded_file($f['tmp_name'], $uploadDirAbs . $fileName)) { fail("Could not save the picture"); }
    $newPicPath = $uploadDirRel . $fileName;
} elseif ($removePic) {
    $newPicPath = '';                     // empty = picture removed
}

// ---- build the UPDATE ----
$sql    = "UPDATE users SET name = ?, email = ?, department = ?, role = ?, status = ?";
$types  = 'sssss';
$params = [$name, $email, $department, $role, $status];

if ($password !== '') {                   // same encryption as login.php / registration
    $sql .= ", password = ?";
    $types .= 's';
    $params[] = password_hash($password, PASSWORD_DEFAULT);
}
if ($newPicPath !== null) {
    $sql .= ", profile_picture = ?";
    $types .= 's';
    $params[] = ($newPicPath === '') ? null : $newPicPath;
}
$sql .= " WHERE id = ?";
$types .= 'i';
$params[] = $id;

$st = $conn->prepare($sql);
$st->bind_param($types, ...$params);
if (!$st->execute()) {
    $err = $conn->error;
    $st->close();
    if ($newPicPath) { @unlink(__DIR__ . '/' . $newPicPath); }
    fail("Error updating user: " . $err);
}
$st->close();

// delete the old picture file only if it lives in our uploads folder
if ($newPicPath !== null && $oldPic && strpos($oldPic, $uploadDirRel) === 0 && strpos($oldPic, '..') === false) {
    @unlink(__DIR__ . '/' . $oldPic);
}

echo json_encode([
    "status"  => "success",
    "message" => "User updated successfully",
    "picture" => $newPicPath === null ? $oldPic : ($newPicPath === '' ? null : $newPicPath),
    "password_changed" => $password !== ''
]);
$conn->close();
