<?php
include 'db.php';
$message = "";

if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $email = $_POST['email'];
    $query = "SELECT * FROM users WHERE email='$email'";
    $result = mysqli_query($conn, $query);

    if (mysqli_num_rows($result) > 0) {
        $reset_link = "reset_password.php?email=" . urlencode($email);
        $message = "Click here to reset your password: <a href='$reset_link'>Reset Password</a>";
    } else {
        $message = "Email not found!";
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Forgot Password</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body style="background: linear-gradient(to right, #6a11cb, #2575fc);">
    <div class="container d-flex justify-content-center align-items-center vh-100">
        <div class="card p-4 shadow-lg" style="width: 400px;">
            <h3 class="text-center">Forgot Password</h3>

            <?php if ($message) : ?>
                <p class="text-center"><?php echo $message; ?></p>
            <?php endif; ?>

            <form method="POST">
                <div class="mb-3">
                    <input type="email" name="email" class="form-control" required placeholder="Enter your email">
                </div>
                <button type="submit" class="btn btn-warning w-100">Submit</button>
            </form>

            <p class="mt-3 text-center"><a href="login.php">Back to Login</a></p>
        </div>
    </div>
</body>
</html>
