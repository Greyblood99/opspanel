<?php

require_once __DIR__ . '/../services/Audit.php';
require_once __DIR__ . '/../services/Privileged.php';
require_once __DIR__ . '/../services/Groups.php';

$message = '';
$success = false;

if (empty($_SESSION['csrf_create_user'])) {
    $_SESSION['csrf_create_user'] = bin2hex(random_bytes(32));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($_SESSION['csrf_create_user'], $token)) {
        Audit::log($_SESSION['user']['id'] ?? null, 'CREATION_UTILISATEUR_CSRF_INVALIDE', 'ECHEC');
        http_response_code(403);
        exit('Requête refusée : jeton CSRF invalide.');
    }

    $username = $_POST['username'] ?? '';
    $groupe   = $_POST['groupe'] ?? '';
    $password = $_POST['password'] ?? '';
    $cible    = is_string($username) ? substr(trim($username), 0, 100) : null;
    $uid      = $_SESSION['user']['id'] ?? null;

    if (!is_string($username) || !preg_match('/\A[a-z][a-z0-9_-]{2,31}\z/', $username)) {
        $message = 'Nom utilisateur invalide.';
        Audit::log($uid, 'CREATION_UTILISATEUR_LINUX', 'ECHEC', $cible);
    } elseif (!is_string($groupe) || !in_array($groupe, Groups::liste(), true)) {
        $message = 'Groupe invalide.';
        Audit::log($uid, 'CREATION_UTILISATEUR_LINUX', 'ECHEC', $cible);
    } elseif (
        !is_string($password) || strlen($password) < 10 || strlen($password) > 128 ||
        strpbrk($password, "\r\n\0") !== false
    ) {
        $message = 'Mot de passe invalide : 10 caractères minimum, sans retour à la ligne.';
        Audit::log($uid, 'CREATION_UTILISATEUR_LINUX', 'ECHEC', $cible);
    } else {
        $res = Privileged::run('create_user', [$username, $groupe], $password . "\n");

        if ($res['code'] === 0 && $res['stdout'] === 'OK') {
            $success = true;
            $message = 'Utilisateur Linux créé avec succès.';
        } else {
            $message = match ($res['code']) {
                2 => 'Login invalide.',
                3 => 'Cet utilisateur existe déjà.',
                4 => 'Mot de passe vide.',
                5 => 'Groupe refusé par le serveur.',
                default => 'Erreur technique lors de la création.',
            };
            error_log('OpsPanel createUser échec code=' . $res['code'] . ' stderr=' . $res['stderr']);
        }

        Audit::log(
            $uid,
            'CREATION_UTILISATEUR_LINUX',
            $success ? 'SUCCES' : 'ECHEC',
            $cible . ' (groupe ' . $groupe . ')'
        );
    }

    $_SESSION['csrf_create_user'] = bin2hex(random_bytes(32));
}

$pageTitle = 'Créer un utilisateur Linux';
require __DIR__ . '/../views/partials/header.php';
?>

<div class="row justify-content-center">
    <div class="col-md-8 col-lg-6">
        <div class="ops-card p-4">
            <h1 class="h4 fw-bold mb-1">Créer un utilisateur Linux</h1>
            <p class="text-secondary small mb-4">Crée un compte système avec son dossier personnel et l'affecte à un groupe autorisé.</p>

            <?php if ($message !== ''): ?>
                <div class="alert <?= $success ? 'alert-success' : 'alert-danger' ?>" role="alert">
                    <?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?>
                </div>
            <?php endif; ?>

            <form method="POST">
                <input type="hidden" name="csrf_token"
                       value="<?= htmlspecialchars($_SESSION['csrf_create_user'], ENT_QUOTES, 'UTF-8') ?>">

                <div class="mb-3">
                    <label for="cu-username" class="form-label fw-medium">Nom d'utilisateur Linux</label>
                    <input id="cu-username" type="text" name="username" class="form-control ops-mono" minlength="3" maxlength="32"
                           pattern="[a-z][a-z0-9_-]{2,31}" placeholder="ex: jdupont" required>
                    <div class="form-text">3 à 32 caractères : minuscules, chiffres, <code>-</code> et <code>_</code>.</div>
                </div>

                <div class="mb-3">
                    <label for="cu-groupe" class="form-label fw-medium">Groupe</label>
                    <select id="cu-groupe" name="groupe" class="form-select" required>
                        <?php foreach (Groups::liste() as $g): ?>
                            <option value="<?= htmlspecialchars($g, ENT_QUOTES, 'UTF-8') ?>">
                                <?= htmlspecialchars($g, ENT_QUOTES, 'UTF-8') ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <div class="mb-4">
                    <label for="cu-password" class="form-label fw-medium">Mot de passe initial</label>
                    <input id="cu-password" type="password" name="password" class="form-control" minlength="10" required>
                    <div class="form-text">10 caractères minimum (transmis par entrée standard).</div>
                </div>

                <div class="d-flex flex-wrap gap-2">
                    <button type="submit" class="btn btn-primary">Créer l'utilisateur</button>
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
