<?php

require_once __DIR__ . '/../../config/database.php';

class Audit
{
    public static function log(
        int|string|null $userId,
        string $action,
        string $resultat = 'SUCCES',
        ?string $cible = null
    ): void {
        $uid = ($userId !== null && $userId !== '') ? (int) $userId : null;
        $cleanAction = substr(trim($action), 0, 255);
        $cleanResultat = substr(trim($resultat), 0, 50);
        $cleanCible = $cible !== null ? substr(trim($cible), 0, 255) : null;
        $ip = substr((string) ($_SERVER['REMOTE_ADDR'] ?? 'LOCAL'), 0, 50);

        // 1. Journalisation système (syslog / journald)
        $syslogMsg = sprintf(
            'opspanel action="%s" resultat="%s" user_id=%s cible="%s" ip=%s',
            addcslashes($cleanAction, "\"\\\r\n"),
            addcslashes($cleanResultat, "\"\\\r\n"),
            $uid !== null ? (string) $uid : 'none',
            addcslashes((string) ($cleanCible ?? '-'), "\"\\\r\n"),
            $ip
        );
        openlog('opspanel', LOG_NDELAY | LOG_PID, LOG_USER);
        syslog(LOG_INFO, $syslogMsg);
        closelog();

        // 2. Journalisation en base MariaDB
        try {
            $pdo = Database::getConnection();
            $stmt = $pdo->prepare(
                'INSERT INTO audit_logs (user_id, action, cible, resultat, ip) VALUES (?, ?, ?, ?, ?)'
            );
            $stmt->execute([
                $uid,
                $cleanAction,
                $cleanCible,
                $cleanResultat,
                $ip,
            ]);
        } catch (Throwable $e) {
            error_log('OpsPanel Audit DB error: ' . $e->getMessage());
        }
    }
}
