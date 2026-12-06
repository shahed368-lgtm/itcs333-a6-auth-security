<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';

ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
ini_set('session.cookie_httponly', '1');
ini_set('session.cookie_samesite', 'Lax');
session_start();

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token    = isset($_POST['csrf_token']) && is_string($_POST['csrf_token']) ? $_POST['csrf_token'] : null;
    $username = isset($_POST['username']) && is_string($_POST['username']) ? trim($_POST['username']) : '';
    $password = isset($_POST['password']) && is_string($_POST['password']) ? $_POST['password'] : '';

    if (!csrf_validate($token)) {
        http_response_code(403);
        $error = 'Invalid or missing security token. Please try again.';
    } elseif (!preg_match('/^[A-Za-z0-9_.-]{3,50}$/', $username)) {
        http_response_code(400);
        $error = 'Username must be 3-50 characters (letters, digits, _ . -).';
    } elseif (strlen($password) < 8) {
        http_response_code(400);
        $error = 'Password must be at least 8 characters.';
    } elseif (!user_create($username, $password)) {
        http_response_code(409);
        $error = 'That username is already taken.';
    } else {
        header('Location: login.php', true, 302);
        exit;
    }
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>
  <?php if ($error !== ''): ?>
    <p style="color:red"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
  <?php endif; ?>
  <form method="post" action="register.php">
    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token(), ENT_QUOTES, 'UTF-8') ?>">
    <label>Username <input name="username" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Register</button>
  </form>
  <p><a href="login.php">Already have an account? Login</a></p>
</body></html>
