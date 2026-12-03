<?php
include 'db.php';

if ($_SERVER["REQUEST_METHOD"] == "POST" && isset($_POST['id'])) {
    $id = $_POST['id'];
    $sql = "DELETE FROM occasional_leaves WHERE id = '$id'";
    echo json_encode(["status" => ($conn->query($sql) ? "success" : "error")]);
}
?>
