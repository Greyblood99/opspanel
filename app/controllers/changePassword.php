<?php

require_once __DIR__ . '/../models/User.php';
require_once __DIR__ . '/../services/Audit.php';
require_once __DIR__ . '/../services/Privileged.php';
require_once __DIR__ . '/../services/LinuxSession.php';
require_once __DIR__ . '/../../config/database.php';

$uid = (int) $_SESSION['user']['id'];
$roleId = (int) $_SESSION['user']['role_id'];
$login = (string) $_SESSION['user']['login'];
$message = '';
$success = false;

if (empty($_SESSION['csrf_change_password'])) {
    $_SESSION['csrf_change_password'] = bin2hex(random_bytes(32));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($_SESSION['csrf_change_password'], $token)) {
        Audit::log($uid, 'CHANGEMENT_MDP_CSRF_INVALIDE', 'ECHEC');
        http_response_code(403);
        exit('Requête refusée : jeton CSRF invalide.');
    }

    $targetType = (string) ($_POST['target_type'] ?? 'opspanel');
    $currentPw = is_string($_POST['current_password'] ?? null) ? $_POST['current_password'] : '';
    $newPw = is_string($_POST['new_password'] ?? null) ? $_POST['new_password'] : '';
    $confirmPw = is_string($_POST['confirm_password'] ?? null) ? $_POST['confirm_password'] : '';

    if (
        strlen($newPw) < 10 || strlen($newPw) > 128 ||
        strpbrk($newPw, "\r\n\0") !== false
    ) {
        $message = 'Nouveau mot de passe invalide : 10 caractères minimum, sans retour à la ligne.';
        Audit::log($uid, $targetType === 'linux' ? 'CHANGEMENT_MDP_LINUX' : 'CHANGEMENT_MDP_OPSPANEL', 'ECHEC', $login . ' (politique)');
    } elseif (!hash_equals($newPw, $confirmPw)) {
        $message = 'Les deux nouveaux mots de passe ne correspondent pas.';
        Audit::log($uid, $targetType === 'linux' ? 'CHANGEMENT_MDP_LINUX' : 'CHANGEMENT_MDP_OPSPANEL', 'ECHEC', $login . ' (confirmation)');
    } elseif ($targetType === 'linux') {
        $authCheck = LinuxSession::authenticate($login, $currentPw);
        if (!$authCheck['ok']) {
            $message = 'Mot de passe Linux actuel incorrect.';
            Audit::log($uid, 'CHANGEMENT_MDP_LINUX', 'ECHEC', $login . ' (auth)');
        } else {
            $res = Privileged::run('reset_password', [$login], $newPw . "\n");
            if ($res['code'] === 0 && $res['stdout'] === 'OK') {
                $success = true;
                $message = 'Mot de passe Linux modifié avec succès.';
                Audit::log($uid, 'CHANGEMENT_MDP_LINUX', 'SUCCES', $login);
            } else {
                $message = match ($res['code']) {
                    3 => 'Compte Linux associé introuvable.',
                    7, 8 => 'Compte protégé : modification refusée.',
                    default => 'Erreur technique lors du changement de mot de passe Linux.',
                };
                Audit::log($uid, 'CHANGEMENT_MDP_LINUX', 'ECHEC', $login);
            }
        }
    } else {
        $user = User::findByLogin($login);
        if (!$user || !password_verify($currentPw, $user['password_hash'])) {
            $message = 'Mot de passe OpsPanel actuel incorrect.';
            Audit::log($uid, 'CHANGEMENT_MDP_OPSPANEL', 'ECHEC', $login . ' (auth)');
        } else {
            $newHash = password_hash($newPw, PASSWORD_DEFAULT);
            $pdo = Database::getConnection();
            $stmt = $pdo->prepare('UPDATE users SET password_hash = ? WHERE id = ?');
            $stmt->execute([$newHash, $uid]);
            session_regenerate_id(true);
            $success = true;
            $message = 'Mot de passe OpsPanel modifié avec succès.';
            Audit::log($uid, 'CHANGEMENT_MDP_OPSPANEL', 'SUCCES', $login);
        }
    }

    $_SESSION['csrf_change_password'] = bin2hex(random_bytes(32));
}

$hasLinuxAccount = LinuxSession::getHumanAccount($login) !== null;
$h = static fn(mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>Changer mon mot de passe — OpsPanel</title>
</head>
<body>
<p>
    <a href="index.php?action=files">Gestionnaire de fichiers</a>
    <?php if ($roleId >= 2): ?>
        | <a href="index.php?action=dashboard">Tableau de bord</a>
    <?php endif; ?>
    <?php if ($roleId === 3): ?>
        | <a href="index.php?action=admin">Administration</a>
    <?php endif; ?>
    | <a href="index.php?action=logout">Déconnexion</a>
</p>

<h1>Changer mon mot de passe (<?= $h($login) ?>)</h1>

<?php if ($message !== ''): ?>
    <p style="font-weight:bold;color:<?= $success ? '#1b5e20' : '#b00020' ?>;">
        <?= $h($message) ?>
    </p>
<?php endif; ?>

<h2>Mot de passe OpsPanel</h2>
<form method="POST" action="index.php?action=changePassword">
    <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_change_password']) ?>">
    <input type="hidden" name="target_type" value="opspanel">
    <label>Mot de passe OpsPanel actuel :<br>
        <input type="password" name="current_password" required>
    </label><br><br>
    <label>Nouveau mot de passe (10 caractères minimum) :<br>
        <input type="password" name="new_password" minlength="10" required>
    </label><br><br>
    <label>Confirmer le nouveau mot de passe :<br>
        <input type="password" name="confirm_password" minlength="10" required>
    </label><br><br>
    <button type="submit">Mettre à jour le mot de passe OpsPanel</button>
</form>

<?php if ($hasLinuxAccount): ?>
    <hr>
    <h2>Mot de passe du compte Linux (<?= $h($login) ?>)</h2>
    <form method="POST" action="index.php?action=changePassword">
        <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_change_password']) ?>">
        <input type="hidden" name="target_type" value="linux">
        <label>Mot de passe Linux actuel :<br>
            <input type="password" name="current_password" required>
        </label><br><br>
        <label>Nouveau mot de passe Linux (10 caractères minimum) :<br>
            <input type="password" name="new_password" minlength="10" required>
        </label><br><br>
        <label>Confirmer le nouveau mot de passe Linux :<br>
            <input type="password" name="confirm_password" minlength="10" required>
        </label><br><br>
        <button type="submit">Mettre à jour mon mot de passe Linux</button>
    </form>
<?php endif; ?>
</body>
</html>
