<?php

require_once __DIR__ . '/../services/Audit.php';
require_once __DIR__ . '/../services/Privileged.php';

// Action sensible : rôle admin + mode administrateur actif
Auth::requireAdminMode();

$uid = (int) $_SESSION['user']['id'];
$message = '';
$success = false;

if (empty($_SESSION['csrf_delete_user'])) {
    $_SESSION['csrf_delete_user'] = bin2hex(random_bytes(32));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($_SESSION['csrf_delete_user'], $token)) {
        Audit::log($uid, 'SUPPRESSION_UTILISATEUR_CSRF_INVALIDE', 'ECHEC');
        http_response_code(403);
        exit('Requête refusée : jeton CSRF invalide.');
    }

    $login   = $_POST['login'] ?? '';
    $confirm = $_POST['confirm'] ?? '';
    $cible   = is_string($login) ? substr(trim($login), 0, 100) : null;

    if (!is_string($login) || !preg_match('/\A[a-z][a-z0-9_-]{2,31}\z/', $login)) {
        $message = 'Login invalide.';
        Audit::log($uid, 'SUPPRESSION_UTILISATEUR_LINUX', 'ECHEC', $cible);
    } elseif (!is_string($confirm) || !hash_equals($login, $confirm)) {
        $message = 'La confirmation ne correspond pas au login.';
        Audit::log($uid, 'SUPPRESSION_UTILISATEUR_LINUX', 'ECHEC', $cible . ' (confirmation)');
    } else {
        $res = Privileged::run('delete_user', [$login]);

        if ($res['code'] === 0 && $res['stdout'] === 'OK') {
            $success = true;
            $message = 'Utilisateur supprimé.';
        } else {
            $message = match ($res['code']) {
                2 => 'Login invalide.',
                3 => 'Utilisateur introuvable.',
                7 => 'Refusé : compte système.',
                8 => 'Refusé : compte protégé.',
                9 => 'La suppression a échoué (session ouverte ?).',
                default => 'Erreur technique lors de la suppression.',
            };
            error_log('OpsPanel deleteUser échec code=' . $res['code'] . ' stderr=' . $res['stderr']);
        }

        Audit::log($uid, 'SUPPRESSION_UTILISATEUR_LINUX', $success ? 'SUCCES' : 'ECHEC', $cible);
    }

    $_SESSION['csrf_delete_user'] = bin2hex(random_bytes(32));
}

$pageTitle = 'Supprimer un utilisateur';
require __DIR__ . '/../views/partials/header.php';
?>

<div class="row justify-content-center">
    <div class="col-md-8 col-lg-6">
        <div class="ops-card border-danger p-4">
            <span class="badge text-bg-danger mb-2">Action irréversible · Mode admin actif</span>
            <h1 class="h4 fw-bold mb-1">Supprimer un utilisateur Linux</h1>
            <p class="text-secondary small mb-4">Le dossier personnel est supprimé avec le compte. Les comptes système et protégés sont refusés.</p>

            <?php if ($message !== ''): ?>
                <div class="alert <?= $success ? 'alert-success' : 'alert-danger' ?>" role="alert">
                    <?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?>
                </div>
            <?php endif; ?>

            <form method="POST">
                <input type="hidden" name="csrf_token"
                       value="<?= htmlspecialchars($_SESSION['csrf_delete_user'], ENT_QUOTES, 'UTF-8') ?>">

                <div class="mb-3">
                    <label for="du-login" class="form-label fw-medium">Login à supprimer</label>
                    <input id="du-login" type="text" name="login" class="form-control ops-mono" required>
                </div>

                <div class="mb-4">
                    <label for="du-confirm" class="form-label fw-medium">Ressaisir le login pour confirmer</label>
                    <input id="du-confirm" type="text" name="confirm" class="form-control ops-mono" required>
                </div>

                <div class="d-flex flex-wrap gap-2">
                    <button type="submit" class="btn btn-danger fw-semibold">Supprimer définitivement</button>
                    <a href="index.php?action=admin" class="btn btn-outline-secondary">Retour à l'administration</a>
                </div>
            </form>
        </div>
    </div>
</div>

<?php require __DIR__ . '/../views/partials/footer.php'; ?>
