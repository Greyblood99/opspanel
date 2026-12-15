<?php

require_once __DIR__ . '/Audit.php';

class Auth
{
    public static function requireRole(int $min): void
    {
        if (empty($_SESSION['user']) || !is_array($_SESSION['user'])) {
            header('Location: index.php?action=login');
            exit;
        }

        if ((int) ($_SESSION['user']['role_id'] ?? 0) < $min) {
            Audit::log(
                (int) $_SESSION['user']['id'],
                'ACCES_REFUSE',
                'ECHEC',
                is_string($_GET['action'] ?? null) ? $_GET['action'] : null
            );
            http_response_code(403);
            exit('Accès interdit');
        }
    }
}
