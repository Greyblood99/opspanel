<?php

require_once __DIR__ . '/../models/User.php';
require_once __DIR__ . '/../services/Audit.php';

if (empty($_SESSION['csrf_login'])) {
    $_SESSION['csrf_login'] = bin2hex(random_bytes(32));
}

$error = '';

if (
    isset($_SERVER['REQUEST_METHOD']) &&
    $_SERVER['REQUEST_METHOD'] === 'POST'
) {
    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($_SESSION['csrf_login'], $token)) {
        Audit::log(null, 'CONNEXION_CSRF_INVALIDE', 'ECHEC');
        http_response_code(403);
        exit('Requête refusée : jeton CSRF invalide.');
    }

    $login = $_POST['login'] ?? '';
    $password = $_POST['password'] ?? '';
    $cibleLogin = is_string($login) ? substr(trim($login), 0, 100) : null;

    if (is_string($login) && is_string($password) && $login !== '' && $password !== '') {
        $user = User::findByLogin($login);

        if ($user && password_verify($password, $user['password_hash'])) {
            session_regenerate_id(true);
            $_SESSION['csrf_login'] = bin2hex(random_bytes(32));

            $resolvedLogin = (string) ($user['login'] ?? $user['username'] ?? $login);

            $_SESSION['user'] = [
                'id' => (int) $user['id'],
                'login' => $resolvedLogin,
                'role_id' => (int) $user['role_id'],
            ];

            Audit::log(
                (int) $user['id'],
                'CONNEXION',
                'SUCCES',
                $resolvedLogin
            );

            $dest = ((int) $user['role_id'] === 1) ? 'files' : 'dashboard';
            header('Location: index.php?action=' . $dest);
            exit;
        }
    }

    Audit::log(null, 'CONNEXION', 'ECHEC', $cibleLogin);
    $_SESSION['csrf_login'] = bin2hex(random_bytes(32));
    $error = 'Identifiants incorrects';
}

require __DIR__ . '/../views/login.php';
