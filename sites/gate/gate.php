<?php
$allowed = ['login-univ-portal.example','univ-portal-verify.example',
            'webmail-univ-login.example','mail-univ-auth.example','univ-sso-check.example'];
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(404);
    echo "Not Found";
    exit;
}
$back = $_POST['back'] ?? '';
if (!in_array($back, $allowed, true)) { $back = 'login-univ-portal.example'; }
$step = $_POST['step'] ?? '1';
$sid  = preg_replace('/[^a-zA-Z0-9]/', '', $_POST['sid'] ?? '');

$rec = ['time' => gmdate('c'), 'src' => $_SERVER['REMOTE_ADDR'] ?? '', 'back' => $back,
        'step' => $step, 'fields' => array_keys($_POST)];
@file_put_contents('/var/lib/osint-lab/gate.log', json_encode($rec) . "\n", FILE_APPEND);

if ($step === '1') {
    header("Location: https://$back/verify?sid=$sid", true, 302);
} else {
    header('Location: https://univ-portal.ac.example/', true, 302);
}
