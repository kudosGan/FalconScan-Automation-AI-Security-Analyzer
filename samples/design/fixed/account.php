<?php
// Panda Test design weaknesses - FIXED example (PHP). Made up for testing Falcon Scan; every value is fake.
$route = "/login";
RateLimiter::attempt('login:' . $_SERVER['REMOTE_ADDR'], 5, fn () => true);
setcookie("session_id", session_id(), ['secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
$token = JWT::encode(['sub' => $_POST['user'], 'exp' => time() + 900], $key, 'HS256');
$user = User::create($request->only(['name', 'email']));
try {
    $user->save();
} catch (Exception $e) {
    error_log("save failed: " . get_class($e));
}
$allowed = ['png' => 'png', 'jpg' => 'jpg'];
$extension = $allowed[strtolower(pathinfo($_FILES['avatar']['name'], PATHINFO_EXTENSION))] ?? null;
if ($extension !== null && $_FILES['avatar']['size'] < 2000000) {
    move_uploaded_file($_FILES['avatar']['tmp_name'], "/srv/uploads/" . bin2hex(random_bytes(16)) . ".img");
}
