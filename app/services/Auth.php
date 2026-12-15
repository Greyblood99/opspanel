<?php

require_once __DIR__ . '/Audit.php';

class Auth
{
    // Durée du mode administrateur, en secondes (5 minutes, non renouvelée)
    public const ADMIN_MODE_DUREE = 300;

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

    public static function adminModeActive(): bool
    {
        $until = $_SESSION['admin_until'] ?? 0;
        return is_int($until) && $until > time();
    }

    public static function adminModeRemaining(): int
    {
        return self::adminModeActive() ? $_SESSION['admin_until'] - time() : 0;
    }

    // À appeler en tête des actions sensibles (suppression, groupe principal, arrêt de processus)
    public static function requireAdminMode(): void
    {
        self::requireRole(3);

        if (!self::adminModeActive()) {
            unset($_SESSION['admin_until']);
            Audit::log(
                (int) $_SESSION['user']['id'],
                'MODE_ADMIN_REQUIS',
                'ECHEC',
                is_string($_GET['action'] ?? null) ? $_GET['action'] : null
            );
            header('Location: index.php?action=adminMode');
            exit;
        }
    }
}
