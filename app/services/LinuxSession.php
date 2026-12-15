<?php

require_once __DIR__ . '/Privileged.php';

class LinuxSession
{
    public const IDENT_REGEX = '/\A[a-z][a-z0-9_-]{2,31}\z/';

    public static function isValidIdent(mixed $val): bool
    {
        return is_string($val) && preg_match(self::IDENT_REGEX, $val) === 1;
    }

    /**
     * Retourne les infos /etc/passwd d'un compte humain (UID >= 1000) ou null.
     */
    public static function getHumanAccount(string $login): ?array
    {
        if (!self::isValidIdent($login)) {
            return null;
        }

        $lines = @file('/etc/passwd', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if (!is_array($lines)) {
            return null;
        }

        foreach ($lines as $line) {
            $parts = explode(':', $line);
            if (count($parts) < 7) {
                continue;
            }
            if ($parts[0] === $login) {
                $uid = (int) $parts[2];
                if ($uid < 1000) {
                    return null;
                }
                return [
                    'login' => $parts[0],
                    'uid' => $uid,
                    'gid' => (int) $parts[3],
                    'home' => $parts[5],
                    'shell' => $parts[6],
                ];
            }
        }

        return null;
    }

    /**
     * Liste les comptes humains (UID >= 1000) présents sur le système.
     */
    public static function listHumanAccounts(): array
    {
        $lines = @file('/etc/passwd', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if (!is_array($lines)) {
            return [];
        }

        $accounts = [];
        foreach ($lines as $line) {
            $parts = explode(':', $line);
            if (count($parts) < 7) {
                continue;
            }
            $uid = (int) $parts[2];
            if ($uid >= 1000 && $uid < 65534 && self::isValidIdent($parts[0])) {
                $accounts[] = [
                    'login' => $parts[0],
                    'uid' => $uid,
                    'home' => $parts[5],
                ];
            }
        }

        usort($accounts, static fn(array $a, array $b): int => strcmp($a['login'], $b['login']));
        return $accounts;
    }

    /**
     * Vérifie un mot de passe Linux réel via auth_linux.sh (stdin uniquement).
     */
    public static function authenticate(string $login, string $password): array
    {
        if (!self::isValidIdent($login)) {
            return ['ok' => false, 'error' => 'Nom de compte Linux invalide.'];
        }
        if ($password === '' || strpbrk($password, "\r\n\0") !== false) {
            return ['ok' => false, 'error' => 'Mot de passe invalide.'];
        }

        $res = Privileged::run('auth_linux', [$login], $password . "\n", 15);
        if ($res['code'] === 0 && $res['stdout'] === 'OK') {
            return ['ok' => true];
        }

        $err = match ($res['code']) {
            2 => 'Nom de compte Linux invalide.',
            3 => 'Compte Linux introuvable.',
            4 => 'Mot de passe vide.',
            7 => 'Compte système interdit (UID < 1000).',
            default => 'Authentification Linux refusée : mot de passe incorrect.',
        };

        return ['ok' => false, 'error' => $err];
    }
}
