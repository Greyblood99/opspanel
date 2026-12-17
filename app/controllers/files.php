<?php

require_once __DIR__ . '/../services/Auth.php';
require_once __DIR__ . '/../services/Audit.php';
require_once __DIR__ . '/../services/Privileged.php';
require_once __DIR__ . '/../services/LinuxSession.php';

$uid = (int) $_SESSION['user']['id'];
$roleId = (int) $_SESSION['user']['role_id'];
$opspanelLogin = (string) $_SESSION['user']['login'];

if (empty($_SESSION['csrf_files'])) {
    $_SESSION['csrf_files'] = bin2hex(random_bytes(32));
}

$message = '';
$success = false;
$editData = null;
$deleteTarget = null;
$renameTarget = null;
$entries = [];
$cleanRel = '';
$targetAccount = null;
$baseDir = '';

// Gestion déconnexion du compte Linux ou authentification Linux
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['op'] ?? '') === 'linux_logout') {
    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($_SESSION['csrf_files'], $token)) {
        Audit::log($uid, 'FICHIERS_CSRF_INVALIDE', 'ECHEC');
        http_response_code(403);
        exit('Requête refusée : jeton CSRF invalide.');
    }
    $oldLinux = $_SESSION['linux_user'] ?? null;
    unset($_SESSION['linux_user'], $_SESSION['terminal_cwd']);
    Audit::log($uid, 'DECONNEXION_LINUX', 'SUCCES', is_string($oldLinux) ? $oldLinux : null);
    $_SESSION['csrf_files'] = bin2hex(random_bytes(32));
    $message = 'Session Linux fermée.';
    $success = true;
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['op'] ?? '') === 'linux_login') {
    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($_SESSION['csrf_files'], $token)) {
        Audit::log($uid, 'AUTH_LINUX_CSRF_INVALIDE', 'ECHEC');
        http_response_code(403);
        exit('Requête refusée : jeton CSRF invalide.');
    }

    // Un utilisateur simple (rôle 1) ne peut s'authentifier que sur son propre compte
    $linuxUser = ($roleId === 1)
        ? $opspanelLogin
        : (is_string($_POST['linux_user'] ?? null) ? trim($_POST['linux_user']) : '');
    $linuxPass = is_string($_POST['linux_password'] ?? null) ? $_POST['linux_password'] : '';

    $authRes = LinuxSession::authenticate($linuxUser, $linuxPass);
    if ($authRes['ok']) {
        session_regenerate_id(true);
        $_SESSION['linux_user'] = $linuxUser;
        $acc = LinuxSession::getHumanAccount($linuxUser);
        $_SESSION['terminal_cwd'] = $acc['home'] ?? ('/home/' . $linuxUser);
        Audit::log($uid, 'AUTH_LINUX', 'SUCCES', $linuxUser);
        $success = true;
        $message = 'Authentifié sous le compte Linux ' . $linuxUser . '.';
    } else {
        Audit::log($uid, 'AUTH_LINUX', 'ECHEC', substr($linuxUser, 0, 100));
        $message = $authRes['error'];
    }
    $_SESSION['csrf_files'] = bin2hex(random_bytes(32));
}

$linuxUser = $_SESSION['linux_user'] ?? null;
$humanAccounts = ($roleId >= 2) ? LinuxSession::listHumanAccounts() : [];

if (is_string($linuxUser) && $linuxUser !== '') {
    $requestedAccount = $_POST['account'] ?? $_GET['account'] ?? $linuxUser;
    if (!is_string($requestedAccount) || $requestedAccount === '') {
        $requestedAccount = $linuxUser;
    }

    if ($roleId === 1 && $requestedAccount !== $linuxUser) {
        Audit::log($uid, 'FICHIERS_ACCES_TIERS_REFUSE', 'ECHEC', substr($requestedAccount, 0, 100));
        $message = 'Accès refusé : un utilisateur ne peut consulter que son propre dossier.';
        $requestedAccount = $linuxUser;
    }

    $accInfo = LinuxSession::getHumanAccount($requestedAccount);
    if ($accInfo === null) {
        Audit::log($uid, 'FICHIERS_COMPTE_INVALIDE', 'ECHEC', substr($requestedAccount, 0, 100));
        $message = 'Compte cible invalide ou compte système interdit.';
        $accInfo = LinuxSession::getHumanAccount($linuxUser);
    }

    if ($accInfo !== null) {
        $targetAccount = $accInfo['login'];
        $baseDir = $accInfo['home'];
        $isThirdParty = ($targetAccount !== $linuxUser);

        $runFs = static function (string $op, array $args, string $stdin = '') use ($linuxUser, $baseDir): array {
            $res = Privileged::run('fs_action', array_merge([$linuxUser, $op, $baseDir], $args), $stdin, 15);
            $decoded = json_decode($res['stdout'], true);
            if (is_array($decoded)) {
                return $decoded;
            }
            return [
                'ok' => false,
                'error' => 'Erreur système lors de l\'opération (' . ($res['stderr'] !== '' ? $res['stderr'] : 'code ' . $res['code']) . ').',
                'code' => 'SYS_ERR',
            ];
        };

        $reqRel = is_string($_POST['rel'] ?? null) ? $_POST['rel'] : (is_string($_GET['path'] ?? null) ? $_GET['path'] : '');

        // Traitement des opérations d'écriture en POST
        if ($_SERVER['REQUEST_METHOD'] === 'POST' && !in_array($_POST['op'] ?? '', ['linux_login', 'linux_logout'], true)) {
            $token = $_POST['csrf_token'] ?? '';
            if (!is_string($token) || !hash_equals($_SESSION['csrf_files'], $token)) {
                Audit::log($uid, 'FICHIERS_CSRF_INVALIDE', 'ECHEC');
                http_response_code(403);
                exit('Requête refusée : jeton CSRF invalide.');
            }

            $op = (string) ($_POST['op'] ?? '');
            $ciblePrefix = $linuxUser . ' -> ' . $targetAccount . ':';

            if ($op === 'mkdir') {
                $parentRel = is_string($_POST['parent_rel'] ?? null) ? $_POST['parent_rel'] : '';
                $name = is_string($_POST['name'] ?? null) ? trim($_POST['name']) : '';
                $res = $runFs('mkdir', [$parentRel, $name]);
                $reqRel = $parentRel;
                if ($res['ok']) {
                    $success = true;
                    $message = 'Dossier créé : ' . $name;
                    Audit::log($uid, 'FICHIERS_MKDIR', 'SUCCES', $ciblePrefix . ($res['rel'] ?? $name));
                } else {
                    $message = $res['error'];
                    Audit::log($uid, 'FICHIERS_MKDIR', 'ECHEC', $ciblePrefix . $parentRel . '/' . $name);
                }
            } elseif ($op === 'touch') {
                $parentRel = is_string($_POST['parent_rel'] ?? null) ? $_POST['parent_rel'] : '';
                $name = is_string($_POST['name'] ?? null) ? trim($_POST['name']) : '';
                $res = $runFs('touch', [$parentRel, $name]);
                $reqRel = $parentRel;
                if ($res['ok']) {
                    $success = true;
                    $message = 'Fichier créé : ' . $name;
                    Audit::log($uid, 'FICHIERS_TOUCH', 'SUCCES', $ciblePrefix . ($res['rel'] ?? $name));
                } else {
                    $message = $res['error'];
                    Audit::log($uid, 'FICHIERS_TOUCH', 'ECHEC', $ciblePrefix . $parentRel . '/' . $name);
                }
            } elseif ($op === 'write') {
                $fileRel = is_string($_POST['file_rel'] ?? null) ? $_POST['file_rel'] : '';
                $content = is_string($_POST['content'] ?? null) ? $_POST['content'] : '';
                // Normalisation des fins de ligne CRLF -> LF envoyées par le navigateur
                $content = str_replace("\r\n", "\n", $content);
                $res = $runFs('write', [$fileRel], $content);
                if ($res['ok']) {
                    $success = true;
                    $message = 'Fichier enregistré de façon atomique (' . ($res['size'] ?? 0) . ' octets).';
                    Audit::log($uid, 'FICHIERS_ECRITURE', 'SUCCES', $ciblePrefix . ($res['rel'] ?? $fileRel));
                    $readAgain = $runFs('read', [$fileRel]);
                    if ($readAgain['ok']) {
                        $editData = $readAgain;
                    }
                } else {
                    $message = $res['error'];
                    Audit::log($uid, 'FICHIERS_ECRITURE', 'ECHEC', $ciblePrefix . $fileRel . ' (' . ($res['code'] ?? '') . ')');
                    $editData = ['rel' => $fileRel, 'content' => $content];
                }
            } elseif ($op === 'rename') {
                $srcRel = is_string($_POST['src_rel'] ?? null) ? $_POST['src_rel'] : '';
                $dstParent = is_string($_POST['dst_parent'] ?? null) ? $_POST['dst_parent'] : '';
                $dstName = is_string($_POST['dst_name'] ?? null) ? trim($_POST['dst_name']) : '';
                $res = $runFs('rename', [$srcRel, $dstParent, $dstName]);
                $reqRel = $dstParent;
                if ($res['ok']) {
                    $success = true;
                    $message = 'Élément déplacé / renommé.';
                    Audit::log($uid, 'FICHIERS_RENOMMAGE', 'SUCCES', $ciblePrefix . $srcRel . ' -> ' . ($res['dst'] ?? $dstName));
                } else {
                    $message = $res['error'];
                    Audit::log($uid, 'FICHIERS_RENOMMAGE', 'ECHEC', $ciblePrefix . $srcRel . ' -> ' . $dstParent . '/' . $dstName);
                }
            } elseif ($op === 'delete') {
                $targetRel = is_string($_POST['target_rel'] ?? null) ? $_POST['target_rel'] : '';
                $recursive = ($_POST['recursive'] ?? '') === '1';
                $confirmCheck = ($_POST['confirm_delete'] ?? '') === '1';

                $parentDir = dirname($targetRel);
                $reqRel = ($parentDir === '.' || $parentDir === '/') ? '' : $parentDir;

                if (!$confirmCheck) {
                    $message = 'Suppression annulée : confirmation non cochée.';
                    Audit::log($uid, 'FICHIERS_SUPPRESSION', 'ECHEC', $ciblePrefix . $targetRel . ' (non confirmée)');
                } elseif ($recursive && !Auth::adminModeActive()) {
                    $message = 'Refusé : la suppression récursive est réservée au mode administrateur actif.';
                    Audit::log($uid, 'FICHIERS_SUPPRESSION_REC_REFUSEE', 'ECHEC', $ciblePrefix . $targetRel);
                } else {
                    $fsOp = $recursive ? 'delete_rec' : 'delete';
                    $res = $runFs($fsOp, [$targetRel]);
                    $auditAction = $recursive ? 'FICHIERS_SUPPRESSION_REC' : 'FICHIERS_SUPPRESSION';
                    if ($res['ok']) {
                        $success = true;
                        $message = 'Élément supprimé.';
                        Audit::log($uid, $auditAction, 'SUCCES', $ciblePrefix . ($res['rel'] ?? $targetRel));
                    } else {
                        $message = $res['error'];
                        Audit::log($uid, $auditAction, 'ECHEC', $ciblePrefix . $targetRel);
                    }
                }
            }

            $_SESSION['csrf_files'] = bin2hex(random_bytes(32));
        }

        // Vues GET spécifiques : édition, confirmation suppression, renommage
        if ($editData === null && isset($_GET['edit']) && is_string($_GET['edit']) && $_GET['edit'] !== '') {
            $editRel = $_GET['edit'];
            $res = $runFs('read', [$editRel]);
            if ($res['ok']) {
                $editData = $res;
                $parentDir = dirname((string) $res['rel']);
                $reqRel = ($parentDir === '.' || $parentDir === '/') ? '' : $parentDir;
                if ($isThirdParty) {
                    Audit::log($uid, 'FICHIERS_ACCES_TIERS', 'SUCCES', $linuxUser . ' -> ' . $targetAccount . ':' . $res['rel']);
                }
            } else {
                $message = $res['error'];
                $act = ($res['code'] ?? '') === 'EACCES' ? 'FICHIERS_TRAVERSEE_OU_DROITS' : 'FICHIERS_LECTURE';
                Audit::log($uid, $act, 'ECHEC', $linuxUser . ' -> ' . $targetAccount . ':' . $editRel);
            }
        } elseif (isset($_GET['confirm_delete']) && is_string($_GET['confirm_delete']) && $_GET['confirm_delete'] !== '') {
            $deleteTarget = $_GET['confirm_delete'];
            $parentDir = dirname($deleteTarget);
            $reqRel = ($parentDir === '.' || $parentDir === '/') ? '' : $parentDir;
        } elseif (isset($_GET['rename']) && is_string($_GET['rename']) && $_GET['rename'] !== '') {
            $renameTarget = $_GET['rename'];
            $parentDir = dirname($renameTarget);
            $reqRel = ($parentDir === '.' || $parentDir === '/') ? '' : $parentDir;
        }

        // Listage du dossier courant
        $listRes = $runFs('list', [$reqRel]);
        if ($listRes['ok']) {
            $entries = $listRes['entries'] ?? [];
            $cleanRel = (string) ($listRes['rel'] ?? '');
            if ($isThirdParty && $_SERVER['REQUEST_METHOD'] === 'GET' && !isset($_GET['edit'])) {
                Audit::log($uid, 'FICHIERS_ACCES_TIERS', 'SUCCES', $linuxUser . ' -> ' . $targetAccount . ':' . ($cleanRel === '' ? '/' : $cleanRel));
            }
        } else {
            if ($message === '') {
                $message = $listRes['error'];
            }
            $isTraversal = str_contains((string) $listRes['error'], 'périmètre')
                || str_contains((string) $listRes['error'], 'traversée')
                || str_contains((string) $listRes['error'], 'Lien');
            $auditAct = $isTraversal
                ? 'FICHIERS_TRAVERSEE_REFUSEE'
                : ($isThirdParty ? 'FICHIERS_ACCES_TIERS' : 'FICHIERS_NAVIGATION');
            Audit::log($uid, $auditAct, 'ECHEC', $linuxUser . ' -> ' . $targetAccount . ':' . $reqRel);

            // Repli sur la racine du compte cible si possible
            if ($reqRel !== '') {
                $fallback = $runFs('list', ['']);
                if ($fallback['ok']) {
                    $entries = $fallback['entries'] ?? [];
                    $cleanRel = '';
                }
            }
        }
    }
}

$h = static fn(mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8');
$buildUrl = static function (array $params): string {
    return 'index.php?' . http_build_query(array_merge(['action' => 'files'], $params));
};
$prefillLinuxUser = ($roleId === 1 || LinuxSession::getHumanAccount($opspanelLogin) !== null) ? $opspanelLogin : '';
$pageTitle = 'Gestionnaire de fichiers';
require __DIR__ . '/../views/partials/header.php';
?>

<div class="d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-2 mb-4">
    <div>
        <h1 class="h3 fw-bold mb-1">Gestionnaire de fichiers (F4)</h1>
        <p class="text-secondary small mb-0">Les opérations de lecture et d'écriture s'exécutent sous l'identité du compte Linux authentifié (le noyau applique les droits).</p>
    </div>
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
                <h2 class="h5 fw-bold mb-2">Authentification au compte Linux</h2>
                <p class="text-secondary small mb-4">Saisis un compte Linux existant (<code class="ops-mono">UID &gt;= 1000</code>) et son mot de passe Linux.</p>
                <form method="POST" action="index.php?action=files">
                    <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_files']) ?>">
                    <input type="hidden" name="op" value="linux_login">
                    <div class="mb-3">
                        <label for="f-linux-user" class="form-label fw-medium">Compte Linux</label>
                        <?php if ($roleId === 1): ?>
                            <input id="f-linux-user" type="text" class="form-control ops-mono" value="<?= $h($opspanelLogin) ?>" disabled>
                        <?php else: ?>
                            <input id="f-linux-user" type="text" name="linux_user" class="form-control ops-mono" value="<?= $h($prefillLinuxUser) ?>" placeholder="ex: jeremie" pattern="[a-z][a-z0-9_-]{2,31}" required>
                        <?php endif; ?>
                    </div>
                    <div class="mb-4">
                        <label for="f-linux-pw" class="form-label fw-medium">Mot de passe Linux</label>
                        <input id="f-linux-pw" type="password" name="linux_password" class="form-control" required>
                    </div>
                    <button type="submit" class="btn btn-primary w-100">Ouvrir la session Linux</button>
                </form>
            </div>
        </div>
    </div>
<?php else: ?>
    <div class="ops-card p-3 mb-3">
        <div class="d-flex flex-column flex-lg-row justify-content-between align-items-lg-center gap-3">
            <div class="d-flex flex-wrap align-items-center gap-2">
                <span class="badge text-bg-success">Identité Linux : <span class="ops-mono"><?= $h($linuxUser) ?></span></span>
                <span class="badge text-bg-light border text-dark">
                    Dossier parcouru : <strong class="ops-mono"><?= $h($targetAccount) ?></strong> (<code class="ops-mono"><?= $h($baseDir) ?></code>)
                </span>
                <form method="POST" action="index.php?action=files" class="d-inline">
                    <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_files']) ?>">
                    <input type="hidden" name="op" value="linux_logout">
                    <button type="submit" class="btn btn-sm btn-outline-secondary">Changer de compte Linux</button>
                </form>
            </div>

            <?php if ($roleId >= 2): ?>
                <form method="GET" action="index.php" class="d-flex align-items-center gap-2">
                    <input type="hidden" name="action" value="files">
                    <label for="f-account" class="small text-secondary text-nowrap mb-0">Compte :</label>
                    <select id="f-account" name="account" class="form-select form-select-sm ops-mono">
                        <?php foreach ($humanAccounts as $acc): ?>
                            <option value="<?= $h($acc['login']) ?>" <?= $targetAccount === $acc['login'] ? 'selected' : '' ?>>
                                <?= $h($acc['login']) ?> (<?= $h($acc['home']) ?>)
                            </option>
                        <?php endforeach; ?>
                    </select>
                    <button type="submit" class="btn btn-sm btn-outline-primary">Ouvrir</button>
                </form>
            <?php endif; ?>
        </div>
    </div>

    <!-- Fil d'Ariane + saisie directe du chemin -->
    <div class="ops-card p-3 mb-3">
        <div class="row g-2 align-items-center">
            <div class="col-lg-7">
                <nav aria-label="Fil d'Ariane">
                    <ol class="breadcrumb mb-0 small ops-mono">
                        <li class="breadcrumb-item">
                            <a href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => ''])) ?>"><?= $h($baseDir) ?></a>
                        </li>
                        <?php
                        if ($cleanRel !== '') {
                            $accPath = '';
                            $parts = explode('/', $cleanRel);
                            $lastIdx = count($parts) - 1;
                            foreach ($parts as $idx => $part) {
                                $accPath = $accPath === '' ? $part : ($accPath . '/' . $part);
                                if ($idx === $lastIdx) {
                                    echo '<li class="breadcrumb-item active" aria-current="page">' . $h($part) . '</li>';
                                } else {
                                    echo '<li class="breadcrumb-item"><a href="' . $h($buildUrl(['account' => $targetAccount, 'path' => $accPath])) . '">' . $h($part) . '</a></li>';
                                }
                            }
                        }
                        ?>
                    </ol>
                </nav>
            </div>
            <div class="col-lg-5">
                <form method="GET" action="index.php" class="d-flex gap-2">
                    <input type="hidden" name="action" value="files">
                    <input type="hidden" name="account" value="<?= $h($targetAccount) ?>">
                    <input type="text" name="path" value="<?= $h($cleanRel) ?>" class="form-control form-control-sm ops-mono" placeholder="Chemin (ex: sous-dossier ou ../../etc)">
                    <button type="submit" class="btn btn-sm btn-outline-secondary text-nowrap">Ouvrir</button>
                </form>
            </div>
        </div>
    </div>

    <?php if ($editData !== null): ?>
        <div class="ops-card p-4 mb-4 border-primary">
            <h2 class="h5 fw-semibold mb-3">Édition du fichier : <code class="ops-mono"><?= $h($editData['rel']) ?></code></h2>
            <form method="POST" action="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel])) ?>">
                <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_files']) ?>">
                <input type="hidden" name="op" value="write">
                <input type="hidden" name="account" value="<?= $h($targetAccount) ?>">
                <input type="hidden" name="file_rel" value="<?= $h($editData['rel']) ?>">
                <div class="mb-3">
                    <textarea name="content" rows="16" class="form-control ops-editor-textarea"><?= $h($editData['content']) ?></textarea>
                </div>
                <div class="d-flex gap-2">
                    <button type="submit" class="btn btn-primary">Enregistrer (atomique)</button>
                    <a href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel])) ?>" class="btn btn-outline-secondary">Fermer l'éditeur</a>
                </div>
            </form>
        </div>
    <?php endif; ?>

    <?php if ($deleteTarget !== null): ?>
        <div class="ops-card p-4 mb-4 border-danger">
            <h2 class="h5 fw-bold text-danger mb-3">Confirmer la suppression : <code class="ops-mono"><?= $h($deleteTarget) ?></code></h2>
            <form method="POST" action="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel])) ?>">
                <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_files']) ?>">
                <input type="hidden" name="op" value="delete">
                <input type="hidden" name="account" value="<?= $h($targetAccount) ?>">
                <input type="hidden" name="target_rel" value="<?= $h($deleteTarget) ?>">
                <div class="form-check mb-2">
                    <input id="f-confirm-del" class="form-check-input" type="checkbox" name="confirm_delete" value="1" required>
                    <label class="form-check-label" for="f-confirm-del">Je confirme la suppression définitive de cet élément.</label>
                </div>
                <?php if (Auth::adminModeActive()): ?>
                    <div class="form-check mb-3">
                        <input id="f-rec-del" class="form-check-input" type="checkbox" name="recursive" value="1">
                        <label class="form-check-label text-danger fw-medium" for="f-rec-del">Suppression récursive (dossier non vide — mode administrateur actif)</label>
                    </div>
                <?php endif; ?>
                <div class="d-flex gap-2 mt-3">
                    <button type="submit" class="btn btn-danger">Supprimer</button>
                    <a href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel])) ?>" class="btn btn-outline-secondary">Annuler</a>
                </div>
            </form>
        </div>
    <?php endif; ?>

    <?php if ($renameTarget !== null): ?>
        <div class="ops-card p-4 mb-4 border-warning">
            <h2 class="h5 fw-semibold mb-3">Renommer / déplacer : <code class="ops-mono"><?= $h($renameTarget) ?></code></h2>
            <form method="POST" action="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel])) ?>" class="row g-3">
                <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_files']) ?>">
                <input type="hidden" name="op" value="rename">
                <input type="hidden" name="account" value="<?= $h($targetAccount) ?>">
                <input type="hidden" name="src_rel" value="<?= $h($renameTarget) ?>">
                <div class="col-md-6">
                    <label for="f-dst-parent" class="form-label fw-medium">Dossier de destination (relatif à la racine)</label>
                    <input id="f-dst-parent" type="text" name="dst_parent" class="form-control ops-mono" value="<?= $h(dirname($renameTarget) === '.' ? '' : dirname($renameTarget)) ?>">
                </div>
                <div class="col-md-6">
                    <label for="f-dst-name" class="form-label fw-medium">Nouveau nom</label>
                    <input id="f-dst-name" type="text" name="dst_name" class="form-control ops-mono" value="<?= $h(basename($renameTarget)) ?>" required>
                </div>
                <div class="col-12 d-flex gap-2">
                    <button type="submit" class="btn btn-primary">Valider</button>
                    <a href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel])) ?>" class="btn btn-outline-secondary">Annuler</a>
                </div>
            </form>
        </div>
    <?php endif; ?>

    <!-- Actions de création -->
    <div class="row g-3 mb-3">
        <div class="col-md-6">
            <form method="POST" action="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel])) ?>" class="ops-card p-3 d-flex gap-2">
                <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_files']) ?>">
                <input type="hidden" name="op" value="mkdir">
                <input type="hidden" name="account" value="<?= $h($targetAccount) ?>">
                <input type="hidden" name="parent_rel" value="<?= $h($cleanRel) ?>">
                <input type="text" name="name" class="form-control form-control-sm ops-mono" placeholder="Nouveau dossier" required>
                <button type="submit" class="btn btn-sm btn-outline-primary text-nowrap">Créer dossier</button>
            </form>
        </div>
        <div class="col-md-6">
            <form method="POST" action="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel])) ?>" class="ops-card p-3 d-flex gap-2">
                <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_files']) ?>">
                <input type="hidden" name="op" value="touch">
                <input type="hidden" name="account" value="<?= $h($targetAccount) ?>">
                <input type="hidden" name="parent_rel" value="<?= $h($cleanRel) ?>">
                <input type="text" name="name" class="form-control form-control-sm ops-mono" placeholder="Nouveau fichier" required>
                <button type="submit" class="btn btn-sm btn-outline-primary text-nowrap">Créer fichier</button>
            </form>
        </div>
    </div>

    <!-- Contenu du dossier -->
    <div class="ops-card overflow-hidden">
        <div class="table-responsive">
            <table class="table table-hover ops-table mb-0">
                <thead>
                    <tr>
                        <th>Nom</th>
                        <th>Type</th>
                        <th>Taille</th>
                        <th>Date de modification</th>
                        <th>Propriétaire</th>
                        <th>Groupe</th>
                        <th>Droits</th>
                        <th class="text-end">Actions</th>
                    </tr>
                </thead>
                <tbody>
                <?php if ($cleanRel !== ''): ?>
                    <?php $up = dirname($cleanRel); $up = ($up === '.' || $up === '/') ? '' : $up; ?>
                    <tr>
                        <td colspan="8">
                            <a class="fw-semibold ops-mono text-decoration-none" href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $up])) ?>">.. (Dossier parent)</a>
                        </td>
                    </tr>
                <?php endif; ?>
                <?php if ($entries === []): ?>
                    <tr><td colspan="8" class="text-center text-secondary py-4">Dossier vide ou inaccessible.</td></tr>
                <?php else: ?>
                    <?php foreach ($entries as $e): ?>
                        <?php
                        $typeBadge = match ($e['type']) {
                            'dir' => 'text-bg-primary',
                            'link' => 'text-bg-warning text-dark',
                            'file' => 'text-bg-light border text-dark',
                            default => 'text-bg-secondary',
                        };
                        ?>
                        <tr>
                            <td class="ops-mono">
                                <?php if ($e['type'] === 'dir' || $e['type'] === 'link'): ?>
                                    <a class="fw-semibold text-decoration-none" href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $e['rel']])) ?>">
                                        <?= $h($e['name']) ?>
                                    </a>
                                <?php else: ?>
                                    <?= $h($e['name']) ?>
                                <?php endif; ?>
                            </td>
                            <td><span class="badge <?= $typeBadge ?>"><?= $h($e['type']) ?></span></td>
                            <td class="ops-mono text-nowrap"><?= $h($e['size_human']) ?></td>
                            <td class="ops-mono text-nowrap"><?= $h($e['mtime']) ?></td>
                            <td class="ops-mono"><?= $h($e['owner']) ?></td>
                            <td class="ops-mono"><?= $h($e['group']) ?></td>
                            <td><code class="ops-mono"><?= $h($e['perms']) ?></code></td>
                            <td class="text-end text-nowrap">
                                <?php if ($e['type'] === 'file' || $e['type'] === 'link'): ?>
                                    <a class="btn btn-sm btn-outline-primary" href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel, 'edit' => $e['rel']])) ?>">Éditer</a>
                                <?php endif; ?>
                                <a class="btn btn-sm btn-outline-secondary" href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel, 'rename' => $e['rel']])) ?>">Renommer</a>
                                <a class="btn btn-sm btn-outline-danger" href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel, 'confirm_delete' => $e['rel']])) ?>">Supprimer</a>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
<?php endif; ?>

<?php require __DIR__ . '/../views/partials/footer.php'; ?>
