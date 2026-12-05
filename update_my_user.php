<?php
// update_my_user.php - a logged-in EMPLOYEE edits ONLY his own email, password and picture.
// Name, department, role and status can not be changed here (the user is taken from the session, never from the form).
session_start();
include 'db.php';
header('Content-Type: application/json; charset=utf-8');

function fail($msg) { echo json_encode(["status" => "error", "message" => $msg]); exit; }

if (!isset($_SESSION['device_user_id']) || ($_SESSION['role'] ?? '') !== 'employee') { fail("Unauthorized"); }
if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fail("Invalid request"); }

$email     = trim((string)($_POST['email'] ?? ''));
$password  = (string)($_POST['password'] ?? '');
$removePic = !empty($_POST['remove_picture']);

if ($email === '' || strlen($email) > 255 || !filter_var($email, FILTER_VALIDATE_EMAIL)) { fail("Please enter a valid email address"); }
if ($password !== '' && (strlen($password) < 8 || strlen($password) > 72)) { fail("Password must be 8 to 72 characters"); }

// my own row
$st = $conn->prepare("SELECT id, profile_picture FROM users WHERE device_user_id = ? LIMIT 1");
$st->bind_param('s', $_SESSION['device_user_id']);
$st->execute();
$st->bind_result($uid, $oldPic);
if (!$st->fetch()) { $st->close(); fail("User not found"); }
$st->close();

// the email is the login name, so it must not belong to another user
$st = $conn->prepare("SELECT id FROM users WHERE email = ? AND id <> ? LIMIT 1");
$st->bind_param('si', $email, $uid);
$st->execute();
$st->store_result();
if ($st->num_rows > 0) { $st->close(); fail("This email is already used by another user"); }
$st->close();

// ---- picture ----
$newPicPath   = null;                       // null = leave as it is, '' = remove
$uploadDirRel = 'uploads/profile_pictures/';
$uploadDirAbs = __DIR__ . '/' . $uploadDirRel;

if (isset($_FILES['profile_picture']) && $_FILES['profile_picture']['error'] !== UPLOAD_ERR_NO_FILE) {
    $f = $_FILES['profile_picture'];
    if ($f['error'] !== UPLOAD_ERR_OK) { fail("Picture upload failed (error code " . (int)$f['error'] . ")"); }
    if ($f['size'] > 2 * 1024 * 1024)  { fail("Picture is too big (maximum 2 MB)"); }
    $mime = (new finfo(FILEINFO_MIME_TYPE))->file($f['tmp_name']);
    $allowed = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp', 'image/gif' => 'gif'];
    if (!isset($allowed[$mime]) || @getimagesize($f['tmp_name']) === false) { fail("Only JPG, PNG, WEBP or GIF pictures are allowed"); }
    if (!is_dir($uploadDirAbs) && !mkdir($uploadDirAbs, 0755, true)) { fail("Could not create the uploads folder"); }
    $fileName = 'user_' . (int)$_SESSION['device_user_id'] . '_' . bin2hex(random_bytes(8)) . '.' . $allowed[$mime];
    if (!move_uploaded_file($f['tmp_name'], $uploadDirAbs . $fileName)) { fail("Could not save the picture"); }
    $newPicPath = $uploadDirRel . $fileName;
} elseif ($removePic) {
    $newPicPath = '';
}

// ---- UPDATE (email + optional password + optional picture) ----
$sql = "UPDATE users SET email = ?";
$types = 's';
$params = [$email];
if ($password !== '') {                      // same encryption as login.php
    $sql .= ", password = ?"; $types .= 's'; $params[] = password_hash($password, PASSWORD_DEFAULT);
}
if ($newPicPath !== null) {
    $sql .= ", profile_picture = ?"; $types .= 's'; $params[] = ($newPicPath === '') ? null : $newPicPath;
}
$sql .= " WHERE id = ?"; $types .= 'i'; $params[] = $uid;

$st = $conn->prepare($sql);
$st->bind_param($types, ...$params);
if (!$st->execute()) {
    $err = $conn->error;
    $st->close();
    if ($newPicPath) { @unlink(__DIR__ . '/' . $newPicPath); }
    fail("Error updating: " . $err);
}
$st->close();

if ($newPicPath !== null && $oldPic && strpos($oldPic, $uploadDirRel) === 0 && strpos($oldPic, '..') === false) {
    @unlink(__DIR__ . '/' . $oldPic);
}
echo json_encode(["status" => "success", "message" => "Updated successfully"]);
$conn->close();
