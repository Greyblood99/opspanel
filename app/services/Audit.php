<?php

require_once __DIR__.'/../../config/database.php';

class Audit
{
    public static function log(
        $userId,
        $action,
        $resultat = 'SUCCES'
    )
    {
        $pdo = Database::getConnection();

        $stmt = $pdo->prepare(
        "
        INSERT INTO audit_logs
        (
            user_id,
            action,
            resultat,
            ip
        )
        VALUES (?, ?, ?, ?)
        ");

        $stmt->execute([
            $userId,
            $action,
            $resultat,
            $_SERVER['REMOTE_ADDR'] ?? 'LOCAL'
        ]);
    }
}
