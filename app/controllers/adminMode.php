<?php

require_once __DIR__ . '/../models/User.php';
require_once __DIR__ . '/../services/Audit.php';

$uid = (int) $_SESSION['user']['id'];
$message = '';

if (empty($_SESSION['csrf_admin_mode'])) {
    $_SESSION['csrf_admin_mode'] = bin2hex(random_bytes(32));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($_SESSION['csrf_admin_mode'], $token)) {
        Audit::log($uid, 'MODE_ADMIN_CSRF_INVALIDE', 'ECHEC');
        http_response_code(403);
        exit('Requête refusée : jeton CSRF invalide.');
    }

    $password = $_POST['password'] ?? '';
    $user = User::findByLogin($_SESSION['user']['login']);

    if (
        is_string($password) && $password !== '' && $user &&
        (int) $user['role_id'] === 3 &&
        password_verify($password, $user['password_hash'])
    ) {
        session_regenerate_id(true);
        $_SESSION['admin_until'] = time() + Auth::ADMIN_MODE_DUREE;
        $_SESSION['csrf_admin_mode'] = bin2hex(random_bytes(32));
        Audit::log($uid, 'MODE_ADMIN_ACTIVE', 'SUCCES');
        header('Location: index.php?action=admin');
        exit;
    }

    Audit::log($uid, 'MODE_ADMIN_ACTIVE', 'ECHEC');
    $_SESSION['csrf_admin_mode'] = bin2hex(random_bytes(32));
    $message = 'Mot de passe incorrect.';
}

$pageTitle = 'Mode administrateur';
require __DIR__ . '/../views/partials/header.php';
?>

<div class="row justify-content-center">
    <div class="col-md-7 col-lg-5">
        <div class="ops-card p-4">
            <span class="badge text-bg-warning text-dark mb-2">Ré-authentification requise</span>
            <h1 class="h4 fw-bold mb-2">Activer le mode administrateur</h1>
            <p class="text-secondary small mb-4">
                Ressaisis ton mot de passe OpsPanel. Le mode reste actif
                <strong><?= (int) (Auth::ADMIN_MODE_DUREE / 60) ?> minutes</strong>, puis retombe tout seul.
            </p>

            <?php if ($message !== ''): ?>
                <div class="alert alert-danger py-2" role="alert">
                    <?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?>
                </div>
            <?php endif; ?>

            <form method="POST">
                <input type="hidden" name="csrf_token"
                       value="<?= htmlspecialchars($_SESSION['csrf_admin_mode'], ENT_QUOTES, 'UTF-8') ?>">
                <div class="mb-3">
                    <label for="admin-password" class="form-label fw-medium">Mot de passe OpsPanel</label>
                    <input id="admin-password" type="password" name="password" class="form-control" placeholder="Mot de passe" required autofocus>
                </div>
                <div class="d-flex gap-2">
                    <button type="submit" class="btn btn-warning fw-semibold">Activer</button>
                    <a href="index.php?action=admin" class="btn btn-outline-secondary">Retour à l'administration</a>
                </div>
            </form>
        </div>
    </div>
</div>

<?php require __DIR__ . '/../views/partials/footer.php'; ?>
