<?php
// maila.php - sends a report only for database users marked Absence/Leave
// who did NOT record attendance today.

include('ZKLib.php');
include('db.php');
require_once 'vendor/autoload.php';
require_once 'vendor/phpmailer/phpmailer/src/PHPMailer.php';
require_once 'vendor/phpmailer/phpmailer/src/SMTP.php';
require_once 'vendor/phpmailer/phpmailer/src/Exception.php';

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

$a = 0;
$zk = new ZKLib('192.168.1.250');
$ret = false;
$deviceDisabled = false;

try {
    $ret = $zk->connect();
    if (!$ret) {
        throw new Exception('Could not connect to the biometric device.');
    }

    $zk->disableDevice();
    $deviceDisabled = true;

    // Load staff from users1 table. posting is the status field.
    $usersQuery = "SELECT userid, name, designation, posting FROM users1";
    $usersResult = mysqli_query($conn, $usersQuery);
    if (!$usersResult) {
        throw new Exception('Database query failed: ' . mysqli_error($conn));
    }

    $users = [];
    while ($row = mysqli_fetch_assoc($usersResult)) {
        $users[(string)$row['userid']] = $row;
    }

    // Collect device IDs that have attendance recorded today.
    $attendance = $zk->getAttendance();
    $today = date('Y-m-d');
    $today2 = date('d-m-Y');
    $presentUsers = [];

    if (is_array($attendance)) {
        foreach ($attendance as $attItem) {
            if (!isset($attItem['timestamp'], $attItem['id'])) continue;
            $attDate = date('Y-m-d', strtotime($attItem['timestamp']));
            if ($attDate === $today) {
                $presentUsers[(string)$attItem['id']] = true;
            }
        }
    }

    // Only include users whose posting status is Absence or Leave and who are not present.
    $filteredAbsentUsers = [];
    foreach ($users as $userID => $user) {
        $status = strtolower(trim((string)$user['posting']));
        if (($status === 'absence' || $status === 'leave') && !isset($presentUsers[$userID])) {
            $filteredAbsentUsers[] = $userID;
        }
    }

    // Build the email report.
    $html = "<div style='font-family:Arial,sans-serif'>";
    $html .= "<h2 style='text-align:center'>Directorate General of Mines &amp; Minerals Attendance Report of Absence and leave L<br>" . htmlspecialchars($today2, ENT_QUOTES, 'UTF-8') . "</h2>";

    if (!empty($filteredAbsentUsers)) {
        $html .= "<table border='1' cellpadding='8' cellspacing='0' style='width:100%;border-collapse:collapse;text-align:center'>";
        $html .= "<thead><tr style='background:#f2f2f2'><th>Serial No</th><th>Name</th><th>Designation</th><th>Status</th></tr></thead><tbody>";
        $serialNo = 1;
        foreach ($filteredAbsentUsers as $userID) {
            $user = $users[$userID];
            $html .= '<tr>';
            $html .= '<td>' . $serialNo++ . '</td>';
            $html .= '<td>' . htmlspecialchars((string)$user['name'], ENT_QUOTES, 'UTF-8') . '</td>';
            $html .= '<td>' . htmlspecialchars((string)$user['designation'], ENT_QUOTES, 'UTF-8') . '</td>';
            $html .= '<td>' . htmlspecialchars((string)$user['posting'], ENT_QUOTES, 'UTF-8') . '</td>';
            $html .= '</tr>';
        }
        $html .= '</tbody></table>';
    } else {
        $html .= "<p style='text-align:center'>No staff marked Absence or Leave without attendance today.</p>";
    }
    $html .= '</div>';

    $to = 'wn954612@gmail.com';
    $subject = 'Attendance Report for ' . $today2;
    $mail = new PHPMailer(true);

    $mail->isSMTP();
    $mail->Host = 'smtp.gmail.com';
    $mail->SMTPAuth = true;
    $mail->Username = 'wn954612@gmail.com';
    // Replace with a newly generated Gmail App Password (not your normal Gmail password).
    $mail->Password = 'kfbs lhzj qmga dykh';
    $mail->SMTPSecure = PHPMailer::ENCRYPTION_SMTPS;
    $mail->Port = 465;
    $mail->Timeout = 20;

    $mail->setFrom('wn954612@gmail.com', 'Biometric Attendance System');
    foreach (explode(',', $to) as $recipient) {
        $recipient = trim($recipient);
        if ($recipient !== '') $mail->addAddress($recipient);
    }
    $mail->isHTML(true);
    $mail->Subject = $subject;
    $mail->Body = $html;
    $mail->AltBody = 'Attendance report for ' . $today2 . '. Please view this email in HTML format.';
    $mail->send();
    $a = 1;

} catch (Throwable $e) {
    echo "<p style='text-align:center;color:red'>Error: " . htmlspecialchars($e->getMessage(), ENT_QUOTES, 'UTF-8') . "</p>";
} finally {
    // Always try to restore and disconnect the device.
    if ($ret) {
        try {
            if ($deviceDisabled) $zk->enableDevice();
        } catch (Throwable $ignored) {}
        try {
            $zk->disconnect();
        } catch (Throwable $ignored) {}
    }
}

if ($a === 1) {
    header('Location: admin_dashboard.php');
    exit;
}
?>
