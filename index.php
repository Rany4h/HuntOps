<?php
session_start();
include 'config/db.php';

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim($_POST['username']);
    $password = $_POST['password'];

    if (!empty($username) && !empty($password)) {
        // Secure Parameterized Database Logic using PDO Prepared Statements
        ///////////////////////////**********
        $stmt = $pdo->prepare('SELECT id, username, password_hash, role FROM users WHERE username = :username');
        $stmt->execute(['username' => $username]);
        $user = $stmt->fetch();

        
        if ($user && password_verify($password, $user['password_hash'])) {
            $_SESSION['user_id'] = $user['id'];
            $_SESSION['username'] = $user['username'];
            $_SESSION['role'] = $user['role'];
            header("Location: dashboard.php");
            exit();
        ///////////////////////////**********
        } else {
            $error = "Invalid operational security credentials entered.";
        }
    } else {
        $error = "Please fill in all authorization fields.";
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>HuntOps Portal - Authentication</title>
    <style>
        body { background-color: #0d1117; color: #c9d1d9; font-family: 'Segoe UI', Arial; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .login-card { background-color: #161b22; padding: 40px; border-radius: 8px; border: 1px solid #30363d; width: 320px; box-shadow: 0 4px 12px rgba(0,0,0,0.5); }
        h2 { color: #58a6ff; text-align: center; margin-bottom: 24px; font-weight: 400; letter-spacing: 1px; }
        input[type="text"], input[type="password"] { width: 100%; padding: 10px; margin: 12px 0; background-color: #0d1117; border: 1px solid #30363d; border-radius: 6px; color: #c9d1d9; box-sizing: border-box; }
        input[type="submit"] { width: 100%; padding: 12px; margin-top: 16px; background-color: #238636; border: none; border-radius: 6px; color: #ffffff; font-weight: bold; cursor: pointer; transition: background 0.2s; }
        input[type="submit"]:hover { background-color: #2ea043; }
        .error-msg { color: #f85149; font-size: 14px; text-align: center; margin-top: 12px; }
        label { font-size: 12px; color: #8b949e; font-weight: bold; }
    </style>
</head>
<body>
    <div class="login-card">
        <h2>HUNTOPS PORTAL</h2>
        <form method="POST" action="">
            <label>Username</label>
            <input type="text" name="username" required autocomplete="off">
            <label>Password</label>
            <input type="password" name="password" required>
            <input type="submit" value="Login">
        </form>
        <?php if (!empty($error)): ?>
            <div class="error-msg"><?php echo htmlspecialchars($error); ?></div>
        <?php endif; ?>
    </div>
</body>
</html>
