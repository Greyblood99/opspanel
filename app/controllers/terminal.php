<?php

require_once __DIR__ . '/../services/Auth.php';
require_once __DIR__ . '/../services/Audit.php';
require_once __DIR__ . '/../services/Privileged.php';
require_once __DIR__ . '/../services/LinuxSession.php';

$uid = (int) $_SESSION['user']['id'];
$roleId = (int) $_SESSION['user']['role_id'];
$opspanelLogin = (string) $_SESSION['user']['login'];

if (empty($_SESSION['csrf_terminal'])) {
    $_SESSION['csrf_terminal'] = bin2hex(random_bytes(32));
}

/**
 * Masque les secrets éventuels dans une commande avant journalisation (F5 / RG04).
 */
$sanitizeCommandForAudit = static function (string $cmd): string {
    $patterns = [
        // Variables et options clé=valeur ou clé valeur
        '/(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|mysql_pwd)\s*=\s*("[^"]*"|\'[^\']*\'|\S+)/' => '$1=[MASQUE]',
        '/(?i)(--(?:password|passwd|pass|secret|token)(?:=|\s+))("[^"]*"|\'[^\']*\'|\S+)/' => '$1[MASQUE]',
        // Option courte mysql -pMOTDEPASSE (sans espace)
        '/(?i)(\bmysql\b[^\n]*?\s-p)([^\s"\']+)/' => '$1[MASQUE]',
        // Mot de passe envoyé en pipe vers chpasswd ou sudo -S
        '/(?i)(echo|printf)\s+("[^"]*"|\'[^\']*\'|[^|;\n]+)\s*\|\s*(sudo\s+-S|chpasswd|passwd)\b/' => '$1 [MASQUE] | $3',
        // En-tête Bearer
        '/(?i)(Bearer\s+)[A-Za-z0-9._\-]+/' => '$1[MASQUE]',
    ];

    $clean = preg_replace(array_keys($patterns), array_values($patterns), $cmd) ?? $cmd;
    $clean = preg_replace('/[\r\n]+/', ' ; ', trim($clean)) ?? trim($clean);
    return substr($clean, 0, 200);
};

$message = '';
$success = false;
$result = null;
$lastCommand = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($_SESSION['csrf_terminal'], $token)) {
        Audit::log($uid, 'INVITE_CSRF_INVALIDE', 'ECHEC');
        http_response_code(403);
        exit('Requête refusée : jeton CSRF invalide.');
    }

    $op = (string) ($_POST['op'] ?? 'exec');

    if ($op === 'linux_login') {
        $linuxUser = is_string($_POST['linux_user'] ?? null) ? trim($_POST['linux_user']) : '';
        $linuxPass = is_string($_POST['linux_password'] ?? null) ? $_POST['linux_password'] : '';
        $authRes = LinuxSession::authenticate($linuxUser, $linuxPass);
        if ($authRes['ok']) {
            session_regenerate_id(true);
            $_SESSION['linux_user'] = $linuxUser;
            $acc = LinuxSession::getHumanAccount($linuxUser);
            $_SESSION['terminal_cwd'] = $acc['home'] ?? ('/home/' . $linuxUser);
            Audit::log($uid, 'AUTH_LINUX', 'SUCCES', $linuxUser);
            $success = true;
            $message = 'Session Linux ouverte pour l\'invite : ' . $linuxUser;
        } else {
            Audit::log($uid, 'AUTH_LINUX', 'ECHEC', substr($linuxUser, 0, 100));
            $message = $authRes['error'];
        }
    } elseif ($op === 'linux_logout') {
        $oldLinux = $_SESSION['linux_user'] ?? null;
        unset($_SESSION['linux_user'], $_SESSION['terminal_cwd']);
        Audit::log($uid, 'DECONNEXION_LINUX', 'SUCCES', is_string($oldLinux) ? $oldLinux : null);
        $success = true;
        $message = 'Session Linux fermée.';
    } elseif ($op === 'exec') {
        $linuxUser = $_SESSION['linux_user'] ?? '';
        if (!is_string($linuxUser) || $linuxUser === '' || LinuxSession::getHumanAccount($linuxUser) === null) {
            $message = 'Veuillez d\'abord vous authentifier sur votre compte Linux.';
            Audit::log($uid, 'INVITE_COMMANDE', 'ECHEC', 'non authentifié Linux');
        } else {
            $command = is_string($_POST['command'] ?? null) ? $_POST['command'] : '';
            $lastCommand = $command;

            if (trim($command) === '') {
                $message = 'Commande vide.';
            } elseif (strlen($command) > 4096 || str_contains($command, "\0")) {
                $message = 'Commande invalide (trop longue ou caractère nul).';
                Audit::log($uid, 'INVITE_COMMANDE', 'ECHEC', $linuxUser . ' (rejet validation)');
            } else {
                $acc = LinuxSession::getHumanAccount($linuxUser);
                $cwd = is_string($_SESSION['terminal_cwd'] ?? null) && $_SESSION['terminal_cwd'] !== ''
                    ? $_SESSION['terminal_cwd']
                    : ($acc['home'] ?? '/tmp');

                // Exécution sous l'identité du compte Linux via stdin (RG03, RG04)
                $res = Privileged::run('exec_user', [$linuxUser, $cwd], $command . "\n", 15);
                $decoded = json_decode($res['stdout'], true);

                if (is_array($decoded) && isset($decoded['code'])) {
                    $result = $decoded;
                    if (!empty($decoded['cwd']) && is_string($decoded['cwd'])) {
                        $_SESSION['terminal_cwd'] = $decoded['cwd'];
                    }
                    $rc = (int) $decoded['code'];
                    $safeCmd = $sanitizeCommandForAudit($command);
                    Audit::log(
                        $uid,
                        'INVITE_COMMANDE',
                        $rc === 0 ? 'SUCCES' : 'ECHEC',
                        $linuxUser . ' [rc=' . $rc . '] ' . $safeCmd
                    );
                } else {
                    $message = 'Erreur technique lors de l\'exécution (' . ($res['stderr'] !== '' ? $res['stderr'] : 'code ' . $res['code']) . ').';
                    Audit::log($uid, 'INVITE_COMMANDE', 'ECHEC', $linuxUser . ' [err_tech]');
                }
            }
        }
    }

    $_SESSION['csrf_terminal'] = bin2hex(random_bytes(32));
}

$linuxUser = $_SESSION['linux_user'] ?? '';
$cwd = $_SESSION['terminal_cwd'] ?? '';
$h = static fn(mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>Invite de commande — OpsPanel</title>
</head>
<body>
<p>
    <a href="index.php?action=dashboard">Tableau de bord</a> |
    <a href="index.php?action=files">Gestionnaire de fichiers</a> |
    <?php if ($roleId === 3): ?>
        <a href="index.php?action=admin">Administration</a> |
    <?php endif; ?>
    <a href="index.php?action=logout">Déconnexion</a>
</p>

<h1>Invite de commande Linux (F5)</h1>

<p style="border:1px solid #b00020;padding:8px;background:#fff5f5;">
    <strong>Avertissement sécurité :</strong> Ne saisissez jamais de mot de passe, jeton ou secret en argument d'une commande
    (toute commande est journalisée avec filtrage automatique des motifs sensibles).
    Les commandes s'exécutent sans aucun privilège sous l'identité du compte Linux connecté ; c'est le noyau qui autorise ou refuse.
</p>

<?php if ($message !== ''): ?>
    <p style="font-weight:bold;color:<?= $success ? '#1b5e20' : '#b00020' ?>;">
        <?= $h($message) ?>
    </p>
<?php endif; ?>

<?php if (!is_string($linuxUser) || $linuxUser === ''): ?>
    <h2>Authentification au compte Linux</h2>
    <form method="POST" action="index.php?action=terminal">
        <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_terminal']) ?>">
        <input type="hidden" name="op" value="linux_login">
        <label>Compte Linux :
            <input type="text" name="linux_user" value="<?= $h($opspanelLogin) ?>" pattern="[a-z][a-z0-9_-]{2,31}" required>
        </label>
        <br><br>
        <label>Mot de passe Linux :
            <input type="password" name="linux_password" required>
        </label>
        <br><br>
        <button type="submit">Ouvrir la session Linux</button>
    </form>
<?php else: ?>
    <p>
        Compte Linux : <strong><?= $h($linuxUser) ?></strong>
        | Dossier courant : <code><?= $h($cwd) ?></code>
        <form method="POST" action="index.php?action=terminal" style="display:inline;margin-left:10px;">
            <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_terminal']) ?>">
            <input type="hidden" name="op" value="linux_logout">
            <button type="submit">Fermer session Linux</button>
        </form>
    </p>

    <form method="POST" action="index.php?action=terminal">
        <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_terminal']) ?>">
        <input type="hidden" name="op" value="exec">
        <label for="cmd"><strong>Commande (transmise par stdin, non interactive, timeout 10 s) :</strong></label><br>
        <input id="cmd" type="text" name="command" value="<?= $h($lastCommand) ?>" size="85" autofocus required placeholder="ex: id ; pwd ; ls -la">
        <button type="submit">Exécuter</button>
    </form>

    <?php if ($result !== null): ?>
        <h2>Résultat (code de retour : <code><?= (int) $result['code'] ?></code>)</h2>
        <?php if (!empty($result['truncated'])): ?>
            <p style="color:#b00020;"><strong>Attention :</strong> sortie tronquée au-delà de 32 Kio.</p>
        <?php endif; ?>

        <h3>Sortie standard (stdout)</h3>
        <pre style="background:#f4f4f4;padding:10px;border:1px solid #ccc;"><?= $h($result['stdout'] !== '' ? $result['stdout'] : '(vide)') ?></pre>

        <?php if ($result['stderr'] !== ''): ?>
            <h3>Sortie d'erreur (stderr)</h3>
            <pre style="background:#fff0f0;padding:10px;border:1px solid #d99;"><?= $h($result['stderr']) ?></pre>
        <?php endif; ?>
    <?php endif; ?>
<?php endif; ?>
</body>
</html>
