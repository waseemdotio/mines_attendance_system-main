<?php
// db.php - Database Connection

$host = "localhost"; // Change this if using a remote DB
$user = "root"; // Your MySQL username
$password = ""; // Your MySQL password
$database = "attendance_system"; // Your database name

$conn = new mysqli($host, $user, $password, $database);

// Check connection
if($conn === false){
    die("ERROR: Could not connect. " . mysqli_connect_error());
    }
?>

