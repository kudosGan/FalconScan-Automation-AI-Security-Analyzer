<?php
// Panda Test design weaknesses - RISKY example (PHP). Made up for testing Falcon Scan; every value is fake.
$route = "/login";
setcookie("session_id", session_id());
$token = JWT::encode(['sub' => $_POST['user']], $key, 'HS256');
$user = User::create($request->all());
try {
    $user->save();
} catch (Exception $e) { }
move_uploaded_file($_FILES['avatar']['tmp_name'], "uploads/avatar.png");
$result = mysqli_query($db, "SELECT 1") or die(mysqli_error($db));
