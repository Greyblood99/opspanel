<?php

class Auth
{
    public static function requireRole(int|array $allowedRoles): void
    {
        if (empty($_SESSION['user']) || !is_array($_SESSION['user'])) {
            header('Location: index.php?action=login');
            exit;
        }

        $allowed = is_array($allowedRoles)
            ? array_map('intval', $allowedRoles)
            : [(int) $allowedRoles];

        $userRole = (int) ($_SESSION['user']['role_id'] ?? 0);

        if (!in_array($userRole, $allowed, true)) {
            http_response_code(403);
            exit('Accès interdit');
        }
    }
}
