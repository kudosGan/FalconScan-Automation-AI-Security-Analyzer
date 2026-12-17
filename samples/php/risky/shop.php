<?php
// Panda Test PHP shop - RISKY example. Made up for testing Falcon Scan; every value is fake. Do not run it.
ini_set('display_errors', '1');
header("Access-Control-Allow-Origin: *");
$db = new mysqli("localhost", "panda", getenv("DB_PASS"), "shop");

$customer = $_GET['customer'];
$result = $db->query("SELECT * FROM orders WHERE customer = '$customer'");

$host = $_POST['host'];
echo shell_exec("ping -c 1 " . $host);

$page = $_GET['page'];
include("pages/" . $page . ".php");

$cart = unserialize($_COOKIE['cart']);

$file = $_GET['file'];
readfile("/srv/panda/files/" . $file);

$ch = curl_init($_GET['url']);
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
echo curl_exec($ch);

header("Location: " . $_GET['next']);

echo "<h1>Hello " . $_GET['name'] . "</h1>";

$password = $_POST['password'];
error_log("login attempt with password " . $password);
if ($password == "PandaTestMaster1") {
    echo "welcome back, admin";
}
$stored = md5($password);
$reset_token = mt_rand(100000, 999999);

$doc = new DOMDocument();
$doc->loadXML(file_get_contents('php://input'), LIBXML_NOENT);
