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
        http_response_code(403);
        exit('Requête refusée : jeton CSRF invalide.');
    }

    $login = $_POST['login'] ?? '';
    $password = $_POST['password'] ?? '';

    if (is_string($login) && is_string($password) && $login !== '' && $password !== '') {
        $user = User::findByLogin($login);

        if ($user && password_verify($password, $user['password_hash'])) {
            session_regenerate_id(true);
            $_SESSION['csrf_login'] = bin2hex(random_bytes(32));

            $_SESSION['user'] = [
                'id' => (int) $user['id'],
                'login' => (string) ($user['login'] ?? $user['username'] ?? $login),
                'role_id' => (int) $user['role_id'],
            ];

            Audit::log(
                (int) $user['id'],
                'CONNEXION'
            );

            header('Location: index.php?action=dashboard');
            exit;
        }
    }

    $_SESSION['csrf_login'] = bin2hex(random_bytes(32));
    $error = 'Identifiants incorrects';
}

require __DIR__ . '/../views/login.php';
