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
?>

<h1>Ajouter un utilisateur à un groupe</h1>

<form method="POST">
    <input type="hidden" name="csrf_token"
           value="<?= htmlspecialchars($_SESSION['csrf_add_group'], ENT_QUOTES, 'UTF-8') ?>">

    <label>Login :</label>
    <input type="text" name="login" minlength="3" maxlength="32" required>
    <br><br>

    <label>Groupe :</label>
    <select name="groupe" required>
        <?php foreach (Groups::liste() as $g): ?>
            <option value="<?= htmlspecialchars($g, ENT_QUOTES, 'UTF-8') ?>">
                <?= htmlspecialchars($g, ENT_QUOTES, 'UTF-8') ?>
            </option>
        <?php endforeach; ?>
    </select>
    <br><br>

    <button type="submit">Ajouter</button>
</form>

<?php if ($message !== ''): ?>
    <p><?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?></p>
<?php endif; ?>

<p>
    <a href="index.php?action=dashboard">Retour au tableau de bord</a>
    <?php if ((int) ($_SESSION['user']['role_id'] ?? 0) === 3): ?>
        | <a href="index.php?action=admin">Administration</a>
    <?php endif; ?>
</p>
