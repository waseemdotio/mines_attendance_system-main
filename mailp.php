<?php
// Include necessary libraries and files
include('ZKLib.php');
include('db.php'); // Include the database connection
include_once('qr_config.php'); // holiday helper functions (same as new_daily.php)
require_once 'vendor/autoload.php'; // Include PhpWord library
require_once 'vendor/phpmailer/phpmailer/src/PHPMailer.php';
require_once 'vendor/phpmailer/phpmailer/src/SMTP.php';
require_once 'vendor/phpmailer/phpmailer/src/Exception.php';

use PhpOffice\PhpWord\PhpWord;
use PhpOffice\PhpWord\IOFactory;
use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\SMTP;
use PHPMailer\PHPMailer\Exception;

// Initialize the ZKTeco device
$zk = new ZKLib('192.168.1.250'); // Your Device IP
$ret = $zk->connect();

if ($ret) {
    $zk->disableDevice();

    // Fetch all users from the database and store them in an associative array
    $usersQuery = "SELECT userid, name, designation, posting FROM users1";
    $usersResult = mysqli_query($conn, $usersQuery);

    $users = [];
    if ($usersResult && mysqli_num_rows($usersResult) > 0) {
        while ($row = mysqli_fetch_assoc($usersResult)) {
            $users[$row['userid']] = [
                'name' => $row['name'],
                'designation' => $row['designation'],
                'posting' => $row['posting']
            ];
        }
    }

    // Fetch attendance from the device
    $attendance = $zk->getAttendance();
    $today = date("Y-m-d");
    $today2 = date("d-m-Y");

    $html = '';
    $presentUsers = [];   // users who punched today
    $leaveImages  = [];   // leave pictures to embed in the mail (cid => file path)
    $leavePicDir  = 'uploads/';   // same folder setting as new_daily.php

    // ---- inline styles (email clients ignore <style>/CSS variables, so everything is inline) ----
    $stBase  = 'display:inline-block;padding:3px 12px;border-radius:999px;font-size:12px;font-weight:bold;';
    $badge = function ($text, $bg, $fg, $extra = '') use ($stBase) {
        return "<span style='{$stBase}background:{$bg};color:{$fg};{$extra}'>{$text}</span>";
    };
    $tdStyle = "padding:10px;border:1px solid #f1e9d9;font-size:14px;";

    // ---- first punch of today per user (Late = first punch after 09:30:00) ----
    $lateLimit  = '09:30:00';
    $firstPunch = [];
    if (!empty($attendance)) {
        foreach ($attendance as $a0) {
            if (date('Y-m-d', strtotime($a0['timestamp'])) == $today) {
                $t0 = date('H:i:s', strtotime($a0['timestamp']));
                $k0 = (string)$a0['id'];
                if (!isset($firstPunch[$k0]) || $t0 < $firstPunch[$k0]) $firstPunch[$k0] = $t0;
            }
        }
    }

    // ---- rows with a punch today (Present / Late) ----
    $rowsHtml = '';
    $serialNo = 1;
    $lateIds  = [];
    if (!empty($attendance)) { // Ensure $attendance is not null
        foreach ($attendance as $attItem) {
            $attDate = date("Y-m-d", strtotime($attItem['timestamp']));
            if ($attDate == $today) {
                $userId = $attItem['id'];
                $userName = isset($users[$userId]['name']) ? $users[$userId]['name'] : 'Unknown';
                $userDesignation = isset($users[$userId]['designation']) ? $users[$userId]['designation'] : 'Unknown';

                $presentUsers[] = $userId;  // Collect present users
                $isLate = isset($firstPunch[(string)$userId]) && $firstPunch[(string)$userId] > $lateLimit;
                if ($isLate) $lateIds[(string)$userId] = true;
                $rowBg  = $isLate ? '#fff3b0' : '#fffdf9';
                $status = $isLate ? $badge('Late', '#f5c518', '#5c4300') : $badge('Present', '#d8efe7', '#1f5c4a');

                $rowsHtml.= "<tr style='background:{$rowBg};'>";
                $rowsHtml.= "<td style='{$tdStyle}'>{$serialNo}</td>";
                $serialNo++;
                $rowsHtml.= "<td style='{$tdStyle}'>{$userId}</td>";
                $rowsHtml.= "<td style='{$tdStyle}'>" . htmlspecialchars($userName) . "</td>";
                $rowsHtml.= "<td style='{$tdStyle}'>" . htmlspecialchars($userDesignation) . "</td>";
                $rowsHtml.= "<td style='{$tdStyle}'>" . ZK\Util::getAttState($attItem['state']) . "</td>";
                $rowsHtml.= "<td style='{$tdStyle}'>" . date("d-m-Y", strtotime($attItem['timestamp'])) . "</td>";
                $rowsHtml.= "<td style='{$tdStyle}'>" . date("H:i:s", strtotime($attItem['timestamp'])) . "</td>";
                $rowsHtml.= "<td style='{$tdStyle}'>" . ZK\Util::getAttType($attItem['type']) . "</td>";
                $rowsHtml.= "<td style='{$tdStyle}'>{$status}</td>";
                $rowsHtml.= "</tr>";
            }
        }
    } else {
        $rowsHtml.= "<tr><td colspan='9' style='padding:20px;text-align:center;color:#7a7166;'>No attendance records found for today.</td></tr>";
    }

    // ---- employees without a punch today: Leave / Holiday / Absent (same logic as new_daily.php) ----
    $todayHoliday = qr_holiday_reason($today, qr_load_holidays($conn));

    $leaveToday = [];   // approved leaves covering today
    try {
        $lq = $conn->prepare("SELECT * FROM leaves_record WHERE status = 'approved' AND start_date <= ? AND end_date >= ?");
        $lq->bind_param('ss', $today, $today);
        $lq->execute();
        $lr = $lq->get_result();
        while ($l = $lr->fetch_assoc()) {
            $leaveToday[(string)$l['device_user_id']] = $l;
        }
        $lq->close();
    } catch (Throwable $e) {
        $leaveToday = [];
    }

    $presentMap = array_flip(array_map('strval', $presentUsers));
    $leaveRows = $holidayRows = $absentRows = [];
    foreach ($users as $uid => $u) {
        if (isset($presentMap[(string)$uid])) continue;
        if ($todayHoliday !== null)               $holidayRows[$uid] = $u;
        elseif (isset($leaveToday[(string)$uid])) $leaveRows[$uid]   = $u;
        else                                      $absentRows[$uid]  = $u;
    }

    $printOther = function ($uid, $u, $bg, $cell) use (&$serialNo, $today, $tdStyle) {
        return "<tr style='background:{$bg};'>"
             . "<td style='{$tdStyle}background:{$bg};'>" . ($serialNo++) . "</td>"
             . "<td style='{$tdStyle}background:{$bg};'>" . htmlspecialchars($uid) . "</td>"
             . "<td style='{$tdStyle}background:{$bg};'>" . htmlspecialchars($u['name'] ?? 'Unknown') . "</td>"
             . "<td style='{$tdStyle}background:{$bg};'>" . htmlspecialchars($u['designation'] ?? 'Unknown') . "</td>"
             . "<td style='{$tdStyle}background:{$bg};'>--</td>"
             . "<td style='{$tdStyle}background:{$bg};'>" . date('d-m-Y', strtotime($today)) . "</td>"
             . "<td style='{$tdStyle}background:{$bg};'>--</td>"
             . "<td style='{$tdStyle}background:{$bg};'>--</td>"
             . "<td style='{$tdStyle}background:{$bg};'>" . $cell . "</td>"
             . "</tr>";
    };

    foreach ($leaveRows as $uid => $u) {
        $l = $leaveToday[(string)$uid];
        $range = ($l['start_date'] === $l['end_date']) ? $l['start_date'] : $l['start_date'] . ' to ' . $l['end_date'];
        $desc  = trim((string)$l['description']) !== '' ? $l['description'] : 'No description';

        // picture / attachment of the leave (embedded inside the mail)
        $picHtml = '';
        foreach (['proof_image','picture','image','photo','attachment','proof','file','document','pic','img'] as $col) {
            if (!empty($l[$col])) {
                $val = (string)$l[$col];
                if (preg_match('#^https?://#i', $val)) {
                    $picHtml = "<br><img src='" . htmlspecialchars($val) . "' width='70' height='70' style='margin-top:6px;border-radius:8px;border:2px solid #2f8068;' alt='Leave picture'>";
                } else {
                    $path = (strpos($val, '/') === 0) ? rtrim($_SERVER['DOCUMENT_ROOT'] ?? '', '/') . $val : __DIR__ . '/' . $leavePicDir . $val;
                    if (is_file($path) && preg_match('#\.(jpe?g|png|gif|webp)$#i', $path)) {
                        $cid = 'leavepic' . preg_replace('/\W/', '', (string)$uid);
                        $leaveImages[$cid] = $path;
                        $picHtml = "<br><img src='cid:{$cid}' width='70' height='70' style='margin-top:6px;border-radius:8px;border:2px solid #2f8068;' alt='Leave picture'>";
                    }
                }
                break;
            }
        }

        $cell = $badge('Leave', '#2f8068', '#ffffff')
              . $badge('Approved', '#1f5c4a', '#ffffff', 'margin-left:4px;')
              . "<div style='margin-top:4px;font-size:12px;color:#7a7166;text-align:left;'>" . htmlspecialchars($desc) . "<br>(" . htmlspecialchars($range) . ")</div>"
              . $picHtml;
        $rowsHtml.= $printOther($uid, $u, '#cfeadf', $cell);
    }
    foreach ($holidayRows as $uid => $u) {
        $cell = $badge('Holiday', '#fbefd0', '#7a5200')
              . "<div style='margin-top:4px;font-size:12px;color:#7a7166;text-align:left;'>" . htmlspecialchars($todayHoliday) . "</div>";
        $rowsHtml.= $printOther($uid, $u, '#fdf6e1', $cell);
    }
    foreach ($absentRows as $uid => $u) {
        $rowsHtml.= $printOther($uid, $u, '#f8d0c8', $badge('Absent', '#c0392b', '#ffffff'));
    }

    // ---- summary counts (same as the chips on new_daily.php) ----
    $nPresent = count($presentMap);
    $nLate    = count($lateIds);
    $nAbsent  = count($absentRows);
    $nLeave   = count($leaveRows);
    $nHoliday = count($holidayRows);
    $nTotal   = $nPresent + $nAbsent + $nLeave + $nHoliday;
    $chip = function ($text, $bg, $fg) {
        return "<span style='display:inline-block;margin:3px;padding:4px 12px;border-radius:999px;font-size:13px;font-weight:bold;background:{$bg};color:{$fg};'>{$text}</span>";
    };

    // ---- build the mail body ----
    $html.= "<div style='width: 90%; margin: 0 auto; font-family:Segoe UI, Arial, sans-serif; color:#221f1c;'>";
    $html.= "<h1 style='text-align: center; margin-bottom: 20px;'>Directorate General of Mines & Minerals Biometric Attendance Record  To Day Date <br>Dated:$today2</h1>";
    $html.= "<div style='text-align:center;margin-bottom:14px;'>"
          . $chip("Total Employees: {$nTotal}", '#e7dcc8', '#34302b')
          . $chip("Present: {$nPresent}", '#d8efe7', '#1f5c4a')
          . $chip("Late (after 9:30): {$nLate}", '#fff3b0', '#5c4300')
          . $chip("Absent: {$nAbsent}", '#f8d0c8', '#983520')
          . $chip("On Leave: {$nLeave}", '#cfeadf', '#1f5c4a')
          . "</div>";
    $html.= "<table border='1' cellpadding='5' cellspacing='0' style='width: 100%; text-align: center; border-collapse: collapse; border:1px solid #e8dfcd;'>";
    $html.= "<tr><th colspan='9' style='background:#b5703a;color:#ffffff;padding:14px 18px;font-size:17px;text-align:left;'>Today's Attendance</th></tr>";
    $html.= "<tr style='background:#34302b;'>";
    foreach (['Serial No','ID','Name','Designation','State','Date','Time','Type','Status'] as $th) {
        $html.= "<th style='background:#34302b;color:#e0a93b;padding:12px;font-size:13px;border-bottom:3px solid #e0a93b;white-space:nowrap;'>{$th}</th>";
    }
    $html.= "</tr>";
    $html.= $rowsHtml;
   $html.= "</table>";

    // Calculate absent users
    $absentUsers = array_diff(array_keys($users), $presentUsers);
    $filteredAbsentUsers = [];
    foreach ($absentUsers as $userID) {
        $posting = strtolower(trim($users[$userID]['posting']));
        if ($posting === 'headquarter' || $posting === 'on leave' || $posting === 'head quarter') {
            $filteredAbsentUsers[] = $userID;
        }
    }

    // Display absent users with specific posting status
    if (!empty($filteredAbsentUsers)) {
      /*  $html.= "<h1 style='text-align: center; margin-top: 30px;'>Directorate General of Mines & Minerals Biometric Late Record<br>Dated:$today2</h1>";
        $html.= "<table border='1' cellpadding='10' style='width: 100%; text-align: center; border-collapse: collapse;'>";
        $html.= "<thead><tr style='background-color: #f2f2f2;'><th>Serial No</th><th>Name</th><th>Designation</th><th>Posting</th></tr></thead>";
        $html.= "<tbody>";*/

        $serialNo = 1;
        foreach ($filteredAbsentUsers as $userID) {
          /*  $html.= "<tr>";
            $html.= "<td>{$serialNo}</td>";
            $serialNo++;
          //  $html.= "<td>{$userID}</td>";
            $html.= "<td>{$users[$userID]['name']}</td>";
            $html.= "<td>{$users[$userID]['designation']}</td>";
            $html.= "<td>{$users[$userID]['posting']}</td>";
            $html.= "</tr>";*/
        }
     //   $html.= "</tbody></table>";
    } else {
       // $html.= "<p style='text-align: center; margin-top: 30px;'>No users with 'headquarter' or 'on leave' status are absent today.</p>";
    }

    $html.= "</div>";

   // $to = 'director.general@mnm.punjab.gov.pk, mansoorjalap@gmail.com, dgmines.gov.pb@gmail.com, padgmm@punjab.gov.pk, irfanaslam.mmd@gmail.com, dirmm.gop@gmail.com, mit.dgmm@punjab.gov.pk, diradmn.dgmm@punjab.gov.pk, manageritpunjab@gmail.com';
    $to = 'wn954612@gmail.com';
    $subject = 'Attendance Report for ' . date('d-m-Y');

    // Set up PHPMailer
    $mail = new PHPMailer(true);

    try {
        
       // Server settings
    $mail->isSMTP();
    $mail->Host = 'smtp.gmail.com';
    $mail->SMTPAuth = true;
     $mail->Username = 'wn954612@gmail.com';
    $mail->Password = 'kfbs lhzj qmga dykh';
    $mail->SMTPSecure = PHPMailer::ENCRYPTION_SMTPS;
    $mail->Port = 465;

        // Recipients
        $mail->setFrom('wn954612@gmail.com', 'Biometric Attendance System');
        foreach (explode(',', $to) as $recipient) {
            $mail->addAddress(trim($recipient));
        }

        // Content
        $mail->isHTML(true);
        $mail->Subject = $subject;
        $mail->Body    = $html;
        foreach ($leaveImages as $cid => $imgPath) { $mail->addEmbeddedImage($imgPath, $cid); }

        // Send email
        $mail->send();
        echo "<p style='text-align: center; color: green;'>Attendance report sent successfully!</p>";
      

$a=1;


        
    } catch (Exception $e) {
        echo "<p style='text-align: center; color: red;'>Message could not be sent. Mailer Error: {$mail->ErrorInfo}</p>";
    }

    // Enable the device and disconnect
    $zk->enableDevice();
    $zk->disconnect();

} else {
    echo "<p style='text-align: center; color: red;'>Could not connect to the device.</p>";
}
?>
<?php
// Redirect to another page in the same folder

if($a == 1)
    {
header("Location: admin_dashboard.php");
exit();
    }
?>