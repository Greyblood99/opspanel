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
$prefillLinuxUser = LinuxSession::getHumanAccount($opspanelLogin) !== null ? $opspanelLogin : '';
$pageTitle = 'Invite de commande';
require __DIR__ . '/../views/partials/header.php';
?>

<div class="mb-3">
    <h1 class="h3 fw-bold mb-1">Invite de commande Linux (F5)</h1>
    <p class="text-secondary small mb-0">Exécution non interactive sous l'identité du compte Linux connecté, sans privilèges (le noyau décide).</p>
</div>

<div class="alert alert-warning mb-4" role="alert">
    <strong>Avertissement sécurité :</strong> Ne saisissez jamais de mot de passe, jeton ou secret en argument d'une commande
    (toute commande est journalisée avec filtrage automatique des motifs sensibles).
</div>

<?php if ($message !== ''): ?>
    <div class="alert <?= $success ? 'alert-success' : 'alert-danger' ?>" role="alert">
        <?= $h($message) ?>
    </div>
<?php endif; ?>

<?php if (!is_string($linuxUser) || $linuxUser === ''): ?>
    <div class="row justify-content-center">
        <div class="col-md-8 col-lg-5">
            <div class="ops-card p-4">
                <h2 class="h5 fw-bold mb-3">Authentification au compte Linux</h2>
                <form method="POST" action="index.php?action=terminal">
                    <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_terminal']) ?>">
                    <input type="hidden" name="op" value="linux_login">
                    <div class="mb-3">
                        <label for="t-linux-user" class="form-label fw-medium">Compte Linux</label>
                        <input id="t-linux-user" type="text" name="linux_user" class="form-control ops-mono" value="<?= $h($prefillLinuxUser) ?>" placeholder="ex: jeremie" pattern="[a-z][a-z0-9_-]{2,31}" required>
                    </div>
                    <div class="mb-4">
                        <label for="t-linux-pw" class="form-label fw-medium">Mot de passe Linux</label>
                        <input id="t-linux-pw" type="password" name="linux_password" class="form-control" required>
                    </div>
                    <button type="submit" class="btn btn-primary w-100">Ouvrir la session Linux</button>
                </form>
            </div>
        </div>
    </div>
<?php else: ?>
    <div class="ops-card p-3 mb-3 d-flex flex-wrap justify-content-between align-items-center gap-2">
        <div class="d-flex flex-wrap align-items-center gap-2">
            <span class="badge text-bg-success">Compte Linux : <span class="ops-mono"><?= $h($linuxUser) ?></span></span>
            <span class="badge text-bg-light border text-dark">Dossier courant : <code class="ops-mono"><?= $h($cwd) ?></code></span>
        </div>
        <form method="POST" action="index.php?action=terminal" class="d-inline">
            <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_terminal']) ?>">
            <input type="hidden" name="op" value="linux_logout">
            <button type="submit" class="btn btn-sm btn-outline-secondary">Fermer session Linux</button>
        </form>
    </div>

    <div class="ops-card p-4 mb-4">
        <form method="POST" action="index.php?action=terminal">
            <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_terminal']) ?>">
            <input type="hidden" name="op" value="exec">
            <label for="cmd" class="form-label fw-semibold">Commande (transmise par <code class="ops-mono">stdin</code>, timeout 10 s)</label>
            <div class="input-group">
                <span class="input-group-text ops-mono bg-dark text-light border-dark">$</span>
                <input id="cmd" type="text" name="command" value="<?= $h($lastCommand) ?>" class="form-control ops-mono" autofocus required placeholder="ex: id ; pwd ; ls -la">
                <button type="submit" class="btn btn-primary fw-semibold">Exécuter</button>
            </div>
        </form>
    </div>

    <?php if ($result !== null): ?>
        <div class="ops-card p-4">
            <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
                <h2 class="h5 fw-semibold mb-0">Résultat d'exécution</h2>
                <span class="badge <?= (int) $result['code'] === 0 ? 'text-bg-success' : 'text-bg-danger' ?>">
                    Code de retour : <?= (int) $result['code'] ?>
                </span>
            </div>

            <?php if (!empty($result['truncated'])): ?>
                <div class="alert alert-warning py-2 small" role="alert">
                    <strong>Attention :</strong> sortie tronquée au-delà de 32 Kio.
                </div>
            <?php endif; ?>

            <h3 class="h6 fw-semibold text-secondary mb-2">Sortie standard (<code class="ops-mono">stdout</code>)</h3>
            <pre class="ops-terminal-out mb-3"><?= $h($result['stdout'] !== '' ? $result['stdout'] : '(vide)') ?></pre>

            <?php if ($result['stderr'] !== ''): ?>
                <h3 class="h6 fw-semibold text-danger mb-2">Sortie d'erreur (<code class="ops-mono">stderr</code>)</h3>
                <pre class="ops-terminal-err mb-0"><?= $h($result['stderr']) ?></pre>
            <?php endif; ?>
        </div>
    <?php endif; ?>
<?php endif; ?>

<?php require __DIR__ . '/../views/partials/footer.php'; ?>
