<?php

require_once __DIR__ . '/../services/Audit.php';
require_once __DIR__ . '/../services/Privileged.php';
require_once __DIR__ . '/../services/Groups.php';

$uid = (int) $_SESSION['user']['id'];
$message = '';
$success = false;

if (empty($_SESSION['csrf_add_group'])) {
    $_SESSION['csrf_add_group'] = bin2hex(random_bytes(32));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($_SESSION['csrf_add_group'], $token)) {
        Audit::log($uid, 'AJOUT_GROUPE_CSRF_INVALIDE', 'ECHEC');
        http_response_code(403);
        exit('Requête refusée : jeton CSRF invalide.');
    }

    $login  = $_POST['login'] ?? '';
    $groupe = $_POST['groupe'] ?? '';
    $cible  = (is_string($login) ? substr(trim($login), 0, 60) : '?')
            . ' (groupe ' . (is_string($groupe) ? substr(trim($groupe), 0, 40) : '?') . ')';

    if (!is_string($login) || !preg_match('/\A[a-z][a-z0-9_-]{2,31}\z/', $login)) {
        $message = 'Login invalide.';
        Audit::log($uid, 'AJOUT_GROUPE_SECONDAIRE', 'ECHEC', $cible);
    } elseif (!is_string($groupe) || !in_array($groupe, Groups::liste(), true)) {
        $message = 'Groupe refusé : il n\'est pas géré par OpsPanel.';
        Audit::log($uid, 'AJOUT_GROUPE_SECONDAIRE', 'ECHEC', $cible);
    } else {
        $res = Privileged::run('add_to_group', [$login, $groupe]);

        if ($res['code'] === 0 && $res['stdout'] === 'OK') {
            $success = true;
            $message = 'Utilisateur ajouté au groupe.';
        } else {
            $message = match ($res['code']) {
                2 => 'Login invalide.',
                3 => 'Utilisateur introuvable.',
                4 => 'Groupe introuvable.',
                5 => 'Groupe refusé par le serveur.',
                7 => 'Refusé : compte système.',
                8 => 'Refusé : compte protégé.',
                9 => 'Le résultat n\'a pas pu être vérifié.',
                10 => 'Cet utilisateur est déjà dans ce groupe.',
                default => 'Erreur technique lors de l\'ajout.',
            };
            error_log('OpsPanel addToGroup échec code=' . $res['code'] . ' stderr=' . $res['stderr']);
        }

        Audit::log($uid, 'AJOUT_GROUPE_SECONDAIRE', $success ? 'SUCCES' : 'ECHEC', $cible);
    }

    $_SESSION['csrf_add_group'] = bin2hex(random_bytes(32));
}

$pageTitle = 'Ajouter à un groupe';
require __DIR__ . '/../views/partials/header.php';
?>

<div class="row justify-content-center">
    <div class="col-md-8 col-lg-6">
        <div class="ops-card p-4">
            <h1 class="h4 fw-bold mb-1">Ajouter un utilisateur à un groupe</h1>
            <p class="text-secondary small mb-4">Ajoute un utilisateur Linux existant à un groupe secondaire autorisé.</p>

            <?php if ($message !== ''): ?>
                <div class="alert <?= $success ? 'alert-success' : 'alert-danger' ?>" role="alert">
                    <?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?>
                </div>
            <?php endif; ?>

            <form method="POST">
                <input type="hidden" name="csrf_token"
                       value="<?= htmlspecialchars($_SESSION['csrf_add_group'], ENT_QUOTES, 'UTF-8') ?>">

                <div class="mb-3">
                    <label for="ag-login" class="form-label fw-medium">Login Linux</label>
                    <input id="ag-login" type="text" name="login" class="form-control ops-mono" minlength="3" maxlength="32" required>
                </div>

                <div class="mb-4">
                    <label for="ag-groupe" class="form-label fw-medium">Groupe secondaire</label>
                    <select id="ag-groupe" name="groupe" class="form-select" required>
                        <?php foreach (Groups::liste() as $g): ?>
                            <option value="<?= htmlspecialchars($g, ENT_QUOTES, 'UTF-8') ?>">
                                <?= htmlspecialchars($g, ENT_QUOTES, 'UTF-8') ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <div class="d-flex flex-wrap gap-2">
                    <button type="submit" class="btn btn-primary">Ajouter</button>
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
