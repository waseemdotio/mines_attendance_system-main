<?php
$host = getenv('DB_HOST') ?: 'localhost';
$port = getenv('DB_PORT') ?: '3306';
$user = getenv('DB_USER') ?: 'root';
$pass = getenv('DB_PASS') ?: '';
$name = getenv('DB_NAME') ?: 'attendance_system';

$conn = new mysqli($host, $user, $pass, $name, (int)$port);

if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error);
}
