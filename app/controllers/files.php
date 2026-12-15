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
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>Gestionnaire de fichiers — OpsPanel</title>
</head>
<body>
<p>
    <?php if ($roleId >= 2): ?>
        <a href="index.php?action=dashboard">Tableau de bord</a> |
        <a href="index.php?action=terminal">Invite de commande</a> |
    <?php endif; ?>
    <?php if ($roleId === 3): ?>
        <a href="index.php?action=admin">Administration</a> |
    <?php endif; ?>
    <?php if ($roleId === 1): ?>
        <a href="index.php?action=changePassword">Changer mon mot de passe</a> |
    <?php endif; ?>
    <a href="index.php?action=logout">Déconnexion</a>
</p>

<h1>Gestionnaire de fichiers (F4)</h1>

<?php if ($message !== ''): ?>
    <p style="font-weight:bold;color:<?= $success ? '#1b5e20' : '#b00020' ?>;">
        <?= $h($message) ?>
    </p>
<?php endif; ?>

<?php if (!is_string($linuxUser) || $linuxUser === ''): ?>
    <h2>Authentification au compte Linux</h2>
    <p>Saisis ton mot de passe Linux. Toutes les opérations de fichiers s'exécuteront sous l'identité de ce compte Linux (le noyau décide des droits).</p>
    <form method="POST" action="index.php?action=files">
        <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_files']) ?>">
        <input type="hidden" name="op" value="linux_login">
        <label>Compte Linux :
            <?php if ($roleId === 1): ?>
                <input type="text" value="<?= $h($opspanelLogin) ?>" disabled>
            <?php else: ?>
                <input type="text" name="linux_user" value="<?= $h($opspanelLogin) ?>" pattern="[a-z][a-z0-9_-]{2,31}" required>
            <?php endif; ?>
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
        Identité Linux active : <strong><?= $h($linuxUser) ?></strong>
        | Dossier parcouru : <strong><?= $h($targetAccount) ?></strong> (<code><?= $h($baseDir) ?></code>)
        <form method="POST" action="index.php?action=files" style="display:inline;margin-left:10px;">
            <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_files']) ?>">
            <input type="hidden" name="op" value="linux_logout">
            <button type="submit">Changer de compte Linux</button>
        </form>
    </p>

    <?php if ($roleId >= 2): ?>
        <form method="GET" action="index.php" style="margin-bottom:12px;">
            <input type="hidden" name="action" value="files">
            <label>Parcourir le dossier du compte :
                <select name="account">
                    <?php foreach ($humanAccounts as $acc): ?>
                        <option value="<?= $h($acc['login']) ?>" <?= $targetAccount === $acc['login'] ? 'selected' : '' ?>>
                            <?= $h($acc['login']) ?> (<?= $h($acc['home']) ?>)
                        </option>
                    <?php endforeach; ?>
                </select>
            </label>
            <button type="submit">Ouvrir</button>
        </form>
    <?php endif; ?>

    <!-- Fil d'Ariane -->
    <p>
        <strong>Fil d'Ariane :</strong>
        <a href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => ''])) ?>"><?= $h($baseDir) ?></a>
        <?php
        if ($cleanRel !== '') {
            $accPath = '';
            foreach (explode('/', $cleanRel) as $part) {
                $accPath = $accPath === '' ? $part : ($accPath . '/' . $part);
                echo ' / <a href="' . $h($buildUrl(['account' => $targetAccount, 'path' => $accPath])) . '">' . $h($part) . '</a>';
            }
        }
        ?>
    </p>

    <!-- Saisie directe d'un chemin (permet aussi de tester la protection anti-traversée) -->
    <form method="GET" action="index.php" style="margin-bottom:14px;">
        <input type="hidden" name="action" value="files">
        <input type="hidden" name="account" value="<?= $h($targetAccount) ?>">
        <label>Aller au chemin :
            <input type="text" name="path" value="<?= $h($cleanRel) ?>" size="40" placeholder="ex: sous-dossier ou ../../etc">
        </label>
        <button type="submit">Ouvrir le chemin</button>
    </form>

    <?php if ($editData !== null): ?>
        <hr>
        <h2>Édition du fichier : <code><?= $h($editData['rel']) ?></code></h2>
        <form method="POST" action="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel])) ?>">
            <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_files']) ?>">
            <input type="hidden" name="op" value="write">
            <input type="hidden" name="account" value="<?= $h($targetAccount) ?>">
            <input type="hidden" name="file_rel" value="<?= $h($editData['rel']) ?>">
            <textarea name="content" rows="18" cols="95"><?= $h($editData['content']) ?></textarea>
            <br><br>
            <button type="submit">Enregistrer (atomique)</button>
            <a href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel])) ?>">Fermer l'éditeur</a>
        </form>
        <hr>
    <?php endif; ?>

    <?php if ($deleteTarget !== null): ?>
        <hr>
        <h2>Confirmer la suppression : <code><?= $h($deleteTarget) ?></code></h2>
        <form method="POST" action="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel])) ?>">
            <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_files']) ?>">
            <input type="hidden" name="op" value="delete">
            <input type="hidden" name="account" value="<?= $h($targetAccount) ?>">
            <input type="hidden" name="target_rel" value="<?= $h($deleteTarget) ?>">
            <label><input type="checkbox" name="confirm_delete" value="1" required> Je confirme la suppression définitive de cet élément.</label>
            <br><br>
            <?php if (Auth::adminModeActive()): ?>
                <label><input type="checkbox" name="recursive" value="1"> Suppression récursive (dossier non vide — mode administrateur actif)</label>
                <br><br>
            <?php endif; ?>
            <button type="submit">Supprimer</button>
            <a href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel])) ?>">Annuler</a>
        </form>
        <hr>
    <?php endif; ?>

    <?php if ($renameTarget !== null): ?>
        <hr>
        <h2>Renommer / déplacer : <code><?= $h($renameTarget) ?></code></h2>
        <form method="POST" action="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel])) ?>">
            <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_files']) ?>">
            <input type="hidden" name="op" value="rename">
            <input type="hidden" name="account" value="<?= $h($targetAccount) ?>">
            <input type="hidden" name="src_rel" value="<?= $h($renameTarget) ?>">
            <label>Dossier de destination (relatif à la racine) :
                <input type="text" name="dst_parent" value="<?= $h(dirname($renameTarget) === '.' ? '' : dirname($renameTarget)) ?>">
            </label>
            <br><br>
            <label>Nouveau nom :
                <input type="text" name="dst_name" value="<?= $h(basename($renameTarget)) ?>" required>
            </label>
            <br><br>
            <button type="submit">Valider</button>
            <a href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel])) ?>">Annuler</a>
        </form>
        <hr>
    <?php endif; ?>

    <!-- Création de dossier et fichier -->
    <div style="margin-bottom:12px;">
        <form method="POST" action="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel])) ?>" style="display:inline;margin-right:16px;">
            <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_files']) ?>">
            <input type="hidden" name="op" value="mkdir">
            <input type="hidden" name="account" value="<?= $h($targetAccount) ?>">
            <input type="hidden" name="parent_rel" value="<?= $h($cleanRel) ?>">
            <input type="text" name="name" placeholder="Nouveau dossier" required>
            <button type="submit">Créer dossier</button>
        </form>

        <form method="POST" action="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel])) ?>" style="display:inline;">
            <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_files']) ?>">
            <input type="hidden" name="op" value="touch">
            <input type="hidden" name="account" value="<?= $h($targetAccount) ?>">
            <input type="hidden" name="parent_rel" value="<?= $h($cleanRel) ?>">
            <input type="text" name="name" placeholder="Nouveau fichier" required>
            <button type="submit">Créer fichier</button>
        </form>
    </div>

    <!-- Contenu du dossier -->
    <table border="1" cellpadding="6" cellspacing="0">
        <thead>
            <tr>
                <th>Nom</th>
                <th>Type</th>
                <th>Taille</th>
                <th>Date de modification</th>
                <th>Propriétaire</th>
                <th>Groupe</th>
                <th>Droits</th>
                <th>Actions</th>
            </tr>
        </thead>
        <tbody>
        <?php if ($cleanRel !== ''): ?>
            <?php $up = dirname($cleanRel); $up = ($up === '.' || $up === '/') ? '' : $up; ?>
            <tr>
                <td colspan="8"><a href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $up])) ?>">.. (Dossier parent)</a></td>
            </tr>
        <?php endif; ?>
        <?php if ($entries === []): ?>
            <tr><td colspan="8">Dossier vide ou inaccessible.</td></tr>
        <?php else: ?>
            <?php foreach ($entries as $e): ?>
                <tr>
                    <td>
                        <?php if ($e['type'] === 'dir' || $e['type'] === 'link'): ?>
                            <a href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $e['rel']])) ?>">
                                <?= $h($e['name']) ?>
                            </a>
                        <?php else: ?>
                            <?= $h($e['name']) ?>
                        <?php endif; ?>
                    </td>
                    <td><?= $h($e['type']) ?></td>
                    <td><?= $h($e['size_human']) ?></td>
                    <td><?= $h($e['mtime']) ?></td>
                    <td><?= $h($e['owner']) ?></td>
                    <td><?= $h($e['group']) ?></td>
                    <td><code><?= $h($e['perms']) ?></code></td>
                    <td>
                        <?php if ($e['type'] === 'file' || $e['type'] === 'link'): ?>
                            <a href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel, 'edit' => $e['rel']])) ?>">Éditer</a> |
                        <?php endif; ?>
                        <a href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel, 'rename' => $e['rel']])) ?>">Renommer/Déplacer</a> |
                        <a href="<?= $h($buildUrl(['account' => $targetAccount, 'path' => $cleanRel, 'confirm_delete' => $e['rel']])) ?>">Supprimer</a>
                    </td>
                </tr>
            <?php endforeach; ?>
        <?php endif; ?>
        </tbody>
    </table>
<?php endif; ?>
</body>
</html>
