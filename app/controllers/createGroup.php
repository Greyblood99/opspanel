<?php

require_once __DIR__ . '/../services/Audit.php';
require_once __DIR__ . '/../services/Privileged.php';
require_once __DIR__ . '/../services/Groups.php';

$uid = (int) $_SESSION['user']['id'];
$message = '';
$success = false;

if (empty($_SESSION['csrf_create_group'])) {
    $_SESSION['csrf_create_group'] = bin2hex(random_bytes(32));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($_SESSION['csrf_create_group'], $token)) {
        Audit::log($uid, 'CREATION_GROUPE_CSRF_INVALIDE', 'ECHEC');
        http_response_code(403);
        exit('Requête refusée : jeton CSRF invalide.');
    }

    $groupe = $_POST['groupe'] ?? '';
    $cible  = is_string($groupe) ? substr(trim($groupe), 0, 100) : null;

    if (!is_string($groupe) || !preg_match('/\A[a-z][a-z0-9_-]{2,31}\z/', $groupe)) {
        $message = 'Nom de groupe invalide (3 à 32 caractères : minuscules, chiffres, - et _).';
        Audit::log($uid, 'CREATION_GROUPE_LINUX', 'ECHEC', $cible);
    } else {
        $res = Privileged::run('create_group', [$groupe]);

        if ($res['code'] === 0 && $res['stdout'] === 'OK') {
            $success = true;
            $message = 'Groupe créé.';
        } else {
            $message = match ($res['code']) {
                2 => 'Nom de groupe invalide.',
                3 => 'Ce groupe existe déjà.',
                6 => 'Erreur lors de l\'enregistrement du groupe.',
                7 => 'Refusé : identifiant de groupe système.',
                default => 'Erreur technique lors de la création du groupe.',
            };
            error_log('OpsPanel createGroup échec code=' . $res['code'] . ' stderr=' . $res['stderr']);
        }

        Audit::log($uid, 'CREATION_GROUPE_LINUX', $success ? 'SUCCES' : 'ECHEC', $cible);
    }

    $_SESSION['csrf_create_group'] = bin2hex(random_bytes(32));
}

$pageTitle = 'Créer un groupe Linux';
require __DIR__ . '/../views/partials/header.php';
?>

<div class="row g-4">
    <div class="col-lg-6">
        <div class="ops-card p-4 h-100">
            <h1 class="h4 fw-bold mb-1">Créer un groupe Linux</h1>
            <p class="text-secondary small mb-4">Crée le groupe sur le système et l'ajoute à la liste blanche <code class="ops-mono">groups.allowed</code>.</p>

            <?php if ($message !== ''): ?>
                <div class="alert <?= $success ? 'alert-success' : 'alert-danger' ?>" role="alert">
                    <?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?>
                </div>
            <?php endif; ?>

            <form method="POST">
                <input type="hidden" name="csrf_token"
                       value="<?= htmlspecialchars($_SESSION['csrf_create_group'], ENT_QUOTES, 'UTF-8') ?>">

                <div class="mb-4">
                    <label for="cg-groupe" class="form-label fw-medium">Nom du groupe</label>
                    <input id="cg-groupe" type="text" name="groupe" class="form-control ops-mono" minlength="3" maxlength="32"
                           pattern="[a-z][a-z0-9_-]{2,31}" placeholder="ex: comptabilite" required>
                    <div class="form-text">3 à 32 caractères : minuscules, chiffres, <code>-</code> et <code>_</code>.</div>
                </div>

                <div class="d-flex flex-wrap gap-2">
                    <button type="submit" class="btn btn-primary">Créer le groupe</button>
                    <a href="index.php?action=admin" class="btn btn-outline-secondary">Retour à l'administration</a>
                </div>
            </form>
        </div>
    </div>

    <div class="col-lg-6">
        <div class="ops-card p-4 h-100">
            <h2 class="h5 fw-semibold mb-3">Groupes gérés par OpsPanel</h2>
            <?php $allowedGroups = Groups::liste(); ?>
            <?php if ($allowedGroups === []): ?>
                <p class="text-secondary mb-0">Aucun groupe enregistré dans la liste blanche.</p>
            <?php else: ?>
                <div class="d-flex flex-wrap gap-2">
                    <?php foreach ($allowedGroups as $g): ?>
                        <span class="badge text-bg-light border text-dark fs-6 fw-normal ops-mono py-2 px-3">
                            <?= htmlspecialchars($g, ENT_QUOTES, 'UTF-8') ?>
                        </span>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
        </div>
    </div>
</div>

<?php require __DIR__ . '/../views/partials/footer.php'; ?>
