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
?>

<h1>Créer un groupe Linux</h1>

<form method="POST">
    <input type="hidden" name="csrf_token"
           value="<?= htmlspecialchars($_SESSION['csrf_create_group'], ENT_QUOTES, 'UTF-8') ?>">

    <label>Nom du groupe :</label>
    <input type="text" name="groupe" minlength="3" maxlength="32"
           pattern="[a-z][a-z0-9_-]{2,31}" required>
    <br><br>

    <button type="submit">Créer le groupe</button>
</form>

<?php if ($message !== ''): ?>
    <p><?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?></p>
<?php endif; ?>

<h2>Groupes gérés par OpsPanel</h2>
<ul>
<?php foreach (Groups::liste() as $g): ?>
    <li><?= htmlspecialchars($g, ENT_QUOTES, 'UTF-8') ?></li>
<?php endforeach; ?>
</ul>

<p><a href="index.php?action=admin">Retour à l'administration</a></p>
