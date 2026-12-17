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
$pageTitle = 'Changer mon mot de passe';
require __DIR__ . '/../views/partials/header.php';
?>

<div class="mb-4">
    <h1 class="h3 fw-bold mb-1">Changer mon mot de passe (<?= $h($login) ?>)</h1>
    <p class="text-secondary mb-0">Minimum 10 caractères, sans retour à la ligne.</p>
</div>

<?php if ($message !== ''): ?>
    <div class="alert <?= $success ? 'alert-success' : 'alert-danger' ?>" role="alert">
        <?= $h($message) ?>
    </div>
<?php endif; ?>

<div class="row g-4">
    <div class="col-lg-6">
        <div class="ops-card p-4 h-100">
            <h2 class="h5 fw-semibold mb-3">Mot de passe OpsPanel</h2>
            <form method="POST" action="index.php?action=changePassword">
                <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_change_password']) ?>">
                <input type="hidden" name="target_type" value="opspanel">
                <div class="mb-3">
                    <label for="ops_current" class="form-label fw-medium">Mot de passe OpsPanel actuel</label>
                    <input id="ops_current" type="password" name="current_password" class="form-control" required>
                </div>
                <div class="mb-3">
                    <label for="ops_new" class="form-label fw-medium">Nouveau mot de passe (10 caractères minimum)</label>
                    <input id="ops_new" type="password" name="new_password" class="form-control" minlength="10" required>
                </div>
                <div class="mb-4">
                    <label for="ops_confirm" class="form-label fw-medium">Confirmer le nouveau mot de passe</label>
                    <input id="ops_confirm" type="password" name="confirm_password" class="form-control" minlength="10" required>
                </div>
                <button type="submit" class="btn btn-primary">Mettre à jour le mot de passe OpsPanel</button>
            </form>
        </div>
    </div>

    <?php if ($hasLinuxAccount): ?>
    <div class="col-lg-6">
        <div class="ops-card p-4 h-100">
            <h2 class="h5 fw-semibold mb-3">Mot de passe du compte Linux (<?= $h($login) ?>)</h2>
            <form method="POST" action="index.php?action=changePassword">
                <input type="hidden" name="csrf_token" value="<?= $h($_SESSION['csrf_change_password']) ?>">
                <input type="hidden" name="target_type" value="linux">
                <div class="mb-3">
                    <label for="lx_current" class="form-label fw-medium">Mot de passe Linux actuel</label>
                    <input id="lx_current" type="password" name="current_password" class="form-control" required>
                </div>
                <div class="mb-3">
                    <label for="lx_new" class="form-label fw-medium">Nouveau mot de passe Linux (10 caractères minimum)</label>
                    <input id="lx_new" type="password" name="new_password" class="form-control" minlength="10" required>
                </div>
                <div class="mb-4">
                    <label for="lx_confirm" class="form-label fw-medium">Confirmer le nouveau mot de passe Linux</label>
                    <input id="lx_confirm" type="password" name="confirm_password" class="form-control" minlength="10" required>
                </div>
                <button type="submit" class="btn btn-primary">Mettre à jour mon mot de passe Linux</button>
            </form>
        </div>
    </div>
    <?php endif; ?>
</div>

<?php require __DIR__ . '/../views/partials/footer.php'; ?>
