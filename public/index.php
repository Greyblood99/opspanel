<?php

ini_set('session.use_strict_mode', '1');
session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'httponly' => true,
    'samesite' => 'Strict',
    'secure'   => !empty($_SERVER['HTTPS']),
]);
session_start();

require_once __DIR__ . '/../app/services/Auth.php';
require_once __DIR__ . '/../app/services/Audit.php';

// Table de routes : action => fichier + rôle minimal (null = public)
$routes = [
    'login'      => ['file' => 'login.php',      'min' => null],
    'logout'     => ['file' => 'logout.php',     'min' => 1],
    'dashboard'  => ['file' => 'dashboard.php',  'min' => 2],
    'admin'      => ['file' => 'admin.php',      'min' => 3],
    'auditLogs'  => ['file' => 'auditLogs.php',  'min' => 3],
    'createUser' => ['file' => 'createUser.php', 'min' => 2],
    'users'      => ['file' => 'users.php',      'min' => 3],
    'createGroup' => ['file' => 'createGroup.php', 'min' => 3],
    'addToGroup' => ['file' => 'addToGroup.php', 'min' => 2],
    'setPrimaryGroup' => ['file' => 'setPrimaryGroup.php', 'min' => 3],
    'adminMode'  => ['file' => 'adminMode.php',  'min' => 3],
    'deleteUser' => ['file' => 'deleteUser.php', 'min' => 3],
    'resetPassword' => ['file' => 'resetPassword.php', 'min' => 2],
    'killProcess' => ['file' => 'killProcess.php', 'min' => 3],
    'files' => ['file' => 'files.php', 'min' => 1],
    'terminal' => ['file' => 'terminal.php', 'min' => 2],
    'changePassword' => ['file' => 'changePassword.php', 'min' => 1],
];

$action = $_GET['action'] ?? 'login';

if (!is_string($action) || !isset($routes[$action])) {
    Audit::log(
        $_SESSION['user']['id'] ?? null,
        'ROUTE_INCONNUE',
        'ECHEC',
        is_string($action) ? $action : null
    );
    http_response_code(404);
    exit('Page introuvable');
}

if ($routes[$action]['min'] !== null) {
    Auth::requireRole($routes[$action]['min']);
}

require __DIR__ . '/../app/controllers/' . $routes[$action]['file'];
