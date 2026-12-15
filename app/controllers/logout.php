<?php

require_once __DIR__ . '/../services/Audit.php';

if (!empty($_SESSION['user'])) {
    Audit::log((int) $_SESSION['user']['id'], 'DECONNEXION', 'SUCCES');
}

$_SESSION = [];

if (ini_get('session.use_cookies')) {
    $p = session_get_cookie_params();
    setcookie(session_name(), '', [
        'expires'  => time() - 42000,
        'path'     => $p['path'],
        'domain'   => $p['domain'],
        'secure'   => $p['secure'],
        'httponly' => $p['httponly'],
        'samesite' => $p['samesite'] ?: 'Strict',
    ]);
}

session_destroy();

header('Location: index.php?action=login');
exit;
