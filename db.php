<?php
$host = getenv('MYSQLHOST') ?: 'localhost';
$port = getenv('MYSQLPORT') ?: '3306';
$user = getenv('MYSQLUSER') ?: 'root';
$pass = getenv('MYSQLPASSWORD') ?: '';
$name = getenv('MYSQLDATABASE') ?: (getenv('MYSQL_DATABASE') ?: 'attendance_system');

$conn = new mysqli($host, $user, $pass, $name, (int)$port);

if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error);
}

