<?php
// Panda Test PHP shop - FIXED example. Made up for testing Falcon Scan; every value is fake.
ini_set('display_errors', '0');
header("Access-Control-Allow-Origin: https://shop.panda-test.example.invalid");
$db = new mysqli("localhost", "panda", getenv("DB_PASS"), "shop");

$statement = $db->prepare("SELECT * FROM orders WHERE customer = ?");
$statement->bind_param("s", $_GET['customer']);
$statement->execute();

$host = $_POST['host'];
if (preg_match('/^[a-z0-9.-]+\.panda-test\.example\.invalid$/', $host)) {
    echo shell_exec("ping -c 1 " . escapeshellarg($host));
}

$pages = ['home' => 'pages/home.php', 'about' => 'pages/about.php'];
include($pages[$_GET['page']] ?? 'pages/home.php');

$cart = json_decode($_COOKIE['cart'] ?? '[]', true);

$file = basename($_GET['file']);
readfile("/srv/panda/files/" . $file);

$ch = curl_init("https://docs.panda-test.example.invalid/");
echo curl_exec($ch);

header("Location: /orders");

echo "<h1>Hello " . htmlspecialchars($_GET['name'], ENT_QUOTES) . "</h1>";

error_log("login attempt for " . $_POST['username']);
$stored = password_hash($_POST['password'], PASSWORD_DEFAULT);
$reset_token = bin2hex(random_bytes(32));

$doc = new DOMDocument();
$doc->loadXML(file_get_contents('php://input'));
