<?php

require_once __DIR__ . '/../services/Auth.php';
require_once __DIR__ . '/../services/Audit.php';
require_once __DIR__ . '/../services/Privileged.php';

// Action sensible : rôle admin + mode administrateur actif
Auth::requireAdminMode();

$uid = (int) $_SESSION['user']['id'];
$message = '';
$success = false;
$procInfo = null;

if (empty($_SESSION['csrf_kill_process'])) {
    $_SESSION['csrf_kill_process'] = bin2hex(random_bytes(32));
}

$protectedNames = [
    'systemd', 'init', 'kthreadd', 'sshd', 'apache2', 'httpd',
    'mysqld', 'mariadbd', 'mariadb', 'rsyslogd', 'syslogd',
    'systemd-journald', 'cron', 'crond', 'dbus-daemon',
    'paie', 'paie-server', 'delphi',
];

$inspectProc = static function (string $pidRaw) use ($protectedNames): array {
    if (!preg_match('/\A[1-9][0-9]{0,6}\z/', $pidRaw) || (int) $pidRaw <= 1) {
        return ['error' => 'PID invalide : identifiant numérique supérieur à 1 requis.', 'code' => 'PID_INVALIDE'];
    }

    $procDir = '/proc/' . $pidRaw;
    if (!is_dir($procDir)) {
        return ['error' => 'Processus introuvable (PID ' . $pidRaw . ').', 'code' => 'INTROUVABLE'];
    }

    $comm = trim((string) (@file_get_contents($procDir . '/comm') ?: ''));
    $statusRaw = (string) (@file_get_contents($procDir . '/status') ?: '');
    $cmdlineRaw = (string) (@file_get_contents($procDir . '/cmdline') ?: '');
    $cmdline = trim(str_replace("\0", ' ', $cmdlineRaw));

    $procUid = null;
    if (preg_match('/^Uid:\s+(\d+)/m', $statusRaw, $m)) {
        $procUid = (int) $m[1];
    }
    $ppid = null;
    if (preg_match('/^PPid:\s+(\d+)/m', $statusRaw, $m)) {
        $ppid = (int) $m[1];
    }

    if ($procUid === null) {
        return ['error' => 'Impossible de lire les attributs du processus.', 'code' => 'ILLISIBLE'];
    }

    if ($procUid < 1000) {
        return [
            'error' => 'Refusé : processus système (UID ' . $procUid . ' < 1000, ' . ($comm !== '' ? $comm : 'inconnu') . ').',
            'code' => 'PROCESSUS_SYSTEME',
            'comm' => $comm,
        ];
    }

    if ($ppid === 2 || $cmdline === '') {
        return [
            'error' => 'Refusé : thread noyau ou processus système protégé.',
            'code' => 'PROCESSUS_SYSTEME',
            'comm' => $comm,
        ];
    }

    $commLower = strtolower($comm);
    $cmdLower = strtolower($cmdline);
    foreach ($protectedNames as $prot) {
        if ($commLower === $prot || str_contains($cmdLower, $prot)) {
            return [
                'error' => 'Refusé : service protégé (' . $comm . ').',
                'code' => 'SERVICE_PROTEGE',
                'comm' => $comm,
            ];
        }
    }

    $ownerName = (string) $procUid;
    if (function_exists('posix_getpwuid')) {
        $pw = posix_getpwuid($procUid);
        if (is_array($pw) && isset($pw['name'])) {
            $ownerName = $pw['name'] . ' (' . $procUid . ')';
        }
    }

    return [
        'pid' => $pidRaw,
        'comm' => $comm !== '' ? $comm : '(inconnu)',
        'uid' => $procUid,
        'owner' => $ownerName,
        'cmdline' => $cmdline !== '' ? $cmdline : $comm,
    ];
};

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($_SESSION['csrf_kill_process'], $token)) {
        Audit::log($uid, 'ARRET_PROCESSUS_CSRF_INVALIDE', 'ECHEC');
        http_response_code(403);
        exit('Requête refusée : jeton CSRF invalide.');
    }

    $pidInput = is_string($_POST['pid'] ?? null) ? trim($_POST['pid']) : '';
    $checked = $inspectProc($pidInput);

    if (isset($checked['error'])) {
        $message = $checked['error'];
        $cible = 'PID ' . substr($pidInput, 0, 20)
            . (isset($checked['comm']) && $checked['comm'] !== '' ? ' (' . $checked['comm'] . ')' : '')
            . ' [' . $checked['code'] . ']';
        Audit::log($uid, 'ARRET_PROCESSUS', 'ECHEC', $cible);
    } else {
        $res = Privileged::run('kill_process', [$checked['pid']]);

        if ($res['code'] === 0 && $res['stdout'] === 'OK') {
            $success = true;
            $message = 'Processus ' . $checked['pid'] . ' (' . $checked['comm'] . ') arrêté.';
        } else {
            $message = match ($res['code']) {
                2 => 'PID invalide.',
                3 => 'Processus introuvable.',
                7 => 'Refusé par le script : processus système (UID < 1000).',
                8 => 'Refusé par le script : service protégé.',
                9 => 'Impossible d\'arrêter le processus.',
                default => 'Erreur technique lors de l\'arrêt du processus.',
            };
            error_log('OpsPanel killProcess échec code=' . $res['code'] . ' stderr=' . $res['stderr']);
        }

        $cible = 'PID ' . $checked['pid'] . ' (' . $checked['comm'] . ')';
        Audit::log($uid, 'ARRET_PROCESSUS', $success ? 'SUCCES' : 'ECHEC', $cible);
    }

    $_SESSION['csrf_kill_process'] = bin2hex(random_bytes(32));
} elseif (isset($_GET['pid']) && is_string($_GET['pid']) && trim($_GET['pid']) !== '') {
    $pidInput = trim($_GET['pid']);
    $checked = $inspectProc($pidInput);
    if (isset($checked['error'])) {
        $message = $checked['error'];
        $cible = 'PID ' . substr($pidInput, 0, 20)
            . (isset($checked['comm']) && $checked['comm'] !== '' ? ' (' . $checked['comm'] . ')' : '')
            . ' [' . $checked['code'] . ']';
        Audit::log($uid, 'ARRET_PROCESSUS', 'ECHEC', $cible);
    } else {
        $procInfo = $checked;
    }
}

$h = static fn(mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8');
$pageTitle = 'Arrêter un processus';
require __DIR__ . '/../views/partials/header.php';
?>

<div class="row justify-content-center">
    <div class="col-lg-8">
        <div class="ops-card p-4">
            <div class="d-flex justify-content-between align-items-center mb-3">
                <h1 class="h4 fw-bold mb-0">Arrêter un processus</h1>
                <span class="badge text-bg-warning text-dark">Mode admin : <?= (int) Auth::adminModeRemaining() ?> s</span>
            </div>
            <p class="text-secondary small mb-4">
                Envoie <code class="ops-mono">SIGTERM</code> puis <code class="ops-mono">SIGKILL</code> si nécessaire. Les processus système (UID &lt; 1000) et les services protégés sont refusés.
            </p>

            <?php if ($message !== ''): ?>
                <div class="alert <?= $success ? 'alert-success' : 'alert-danger' ?>" role="alert">
                    <?= $h($message) ?>
                </div>
            <?php endif; ?>

            <?php if ($procInfo !== null): ?>
                <div class="border border-danger rounded p-3 mb-4 bg-danger-subtle bg-opacity-10">
                    <h2 class="h6 fw-bold text-danger mb-3">Confirmation requise</h2>
                    <dl class="row mb-0 small">
                        <dt class="col-sm-4">PID</dt>
                        <dd class="col-sm-8 ops-mono"><?= $h($procInfo['pid']) ?></dd>
                        <dt class="col-sm-4">Nom du processus</dt>
                        <dd class="col-sm-8"><code class="ops-mono fw-bold"><?= $h($procInfo['comm']) ?></code></dd>
                        <dt class="col-sm-4">Propriétaire</dt>
                        <dd class="col-sm-8 ops-mono"><?= $h($procInfo['owner']) ?></dd>
                        <dt class="col-sm-4">Ligne de commande</dt>
                        <dd class="col-sm-8"><code class="ops-mono text-break"><?= $h($procInfo['cmdline']) ?></code></dd>
                    </dl>
                </div>

                <form method="POST" action="index.php?action=killProcess" class="d-flex flex-wrap gap-2">
                    <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_kill_process']) ?>">
                    <input type="hidden" name="pid" value="<?= $h($procInfo['pid']) ?>">
                    <button type="submit" class="btn btn-danger fw-semibold">
                        Confirmer l'arrêt de <?= $h($procInfo['comm']) ?> (PID <?= $h($procInfo['pid']) ?>)
                    </button>
                    <a href="index.php?action=dashboard" class="btn btn-outline-secondary">Annuler</a>
                </form>
            <?php else: ?>
                <form method="GET" action="index.php" class="row g-2 align-items-end">
                    <input type="hidden" name="action" value="killProcess">
                    <div class="col-sm-6">
                        <label for="kill-pid" class="form-label fw-medium">PID du processus à inspecter</label>
                        <input id="kill-pid" type="number" name="pid" min="2" step="1" class="form-control" required>
                    </div>
                    <div class="col-sm-6 d-flex gap-2">
                        <button type="submit" class="btn btn-danger">Vérifier et confirmer</button>
                        <a href="index.php?action=dashboard" class="btn btn-outline-secondary">Tableau de bord</a>
                    </div>
                </form>
            <?php endif; ?>
        </div>
    </div>
</div>

<?php require __DIR__ . '/../views/partials/footer.php'; ?>
