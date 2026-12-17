<?php

require_once __DIR__ . '/../services/Audit.php';
require_once __DIR__ . '/../services/Privileged.php';

$uid = (int) $_SESSION['user']['id'];
$message = '';
$success = false;

if (empty($_SESSION['csrf_reset_password'])) {
    $_SESSION['csrf_reset_password'] = bin2hex(random_bytes(32));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($_SESSION['csrf_reset_password'], $token)) {
        Audit::log($uid, 'REINIT_MDP_CSRF_INVALIDE', 'ECHEC');
        http_response_code(403);
        exit('Requête refusée : jeton CSRF invalide.');
    }

    $login = $_POST['login'] ?? '';
    $pw1   = $_POST['password'] ?? '';
    $pw2   = $_POST['password2'] ?? '';
    $cible = is_string($login) ? substr(trim($login), 0, 100) : null;

    if (!is_string($login) || !preg_match('/\A[a-z][a-z0-9_-]{2,31}\z/', $login)) {
        $message = 'Login invalide.';
        Audit::log($uid, 'REINIT_MDP_LINUX', 'ECHEC', $cible);
    } elseif (
        !is_string($pw1) || !is_string($pw2) ||
        strlen($pw1) < 10 || strlen($pw1) > 128 ||
        strpbrk($pw1, "\r\n\0") !== false
    ) {
        $message = 'Mot de passe invalide : 10 caractères minimum, sans retour à la ligne.';
        Audit::log($uid, 'REINIT_MDP_LINUX', 'ECHEC', $cible . ' (politique)');
    } elseif (!hash_equals($pw1, $pw2)) {
        $message = 'Les deux mots de passe ne correspondent pas.';
        Audit::log($uid, 'REINIT_MDP_LINUX', 'ECHEC', $cible . ' (confirmation)');
    } else {
        $res = Privileged::run('reset_password', [$login], $pw1 . "\n");

        if ($res['code'] === 0 && $res['stdout'] === 'OK') {
            $success = true;
            $message = 'Mot de passe réinitialisé.';
        } else {
            $message = match ($res['code']) {
                2 => 'Login invalide.',
                3 => 'Utilisateur introuvable.',
                4 => 'Mot de passe trop faible.',
                7 => 'Refusé : compte système.',
                8 => 'Refusé : compte protégé.',
                default => 'Erreur technique lors de la réinitialisation.',
            };
            error_log('OpsPanel resetPassword échec code=' . $res['code'] . ' stderr=' . $res['stderr']);
        }

        Audit::log($uid, 'REINIT_MDP_LINUX', $success ? 'SUCCES' : 'ECHEC', $cible);
    }

    $_SESSION['csrf_reset_password'] = bin2hex(random_bytes(32));
}

$pageTitle = 'Réinitialiser un mot de passe';
require __DIR__ . '/../views/partials/header.php';
?>

<div class="row justify-content-center">
    <div class="col-md-8 col-lg-6">
        <div class="ops-card p-4">
            <h1 class="h4 fw-bold mb-1">Réinitialiser un mot de passe Linux</h1>
            <p class="text-secondary small mb-4">Le nouveau mot de passe (10 caractères minimum) est transmis via l'entrée standard.</p>

            <?php if ($message !== ''): ?>
                <div class="alert <?= $success ? 'alert-success' : 'alert-danger' ?>" role="alert">
                    <?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?>
                </div>
            <?php endif; ?>

            <form method="POST">
                <input type="hidden" name="csrf_token"
                       value="<?= htmlspecialchars($_SESSION['csrf_reset_password'], ENT_QUOTES, 'UTF-8') ?>">

                <div class="mb-3">
                    <label for="rp-login" class="form-label fw-medium">Login Linux</label>
                    <input id="rp-login" type="text" name="login" class="form-control ops-mono" minlength="3" maxlength="32" required>
                </div>

                <div class="mb-3">
                    <label for="rp-pw1" class="form-label fw-medium">Nouveau mot de passe (10 caractères minimum)</label>
                    <input id="rp-pw1" type="password" name="password" class="form-control" minlength="10" required>
                </div>

                <div class="mb-4">
                    <label for="rp-pw2" class="form-label fw-medium">Confirmer le mot de passe</label>
                    <input id="rp-pw2" type="password" name="password2" class="form-control" minlength="10" required>
                </div>

                <div class="d-flex flex-wrap gap-2">
                    <button type="submit" class="btn btn-primary">Réinitialiser</button>
                    <a href="index.php?action=dashboard" class="btn btn-outline-secondary">Tableau de bord</a>
                    <?php if ((int) ($_SESSION['user']['role_id'] ?? 0) === 3): ?>
                        <a href="index.php?action=admin" class="btn btn-outline-secondary">Administration</a>
                    <?php endif; ?>
                </div>
            </form>
        </div>
    </div>
</div>

<?php require __DIR__ . '/../views/partials/footer.php'; ?>
