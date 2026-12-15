<?php

require_once __DIR__ . '/../services/Auth.php';
require_once __DIR__ . '/../services/Audit.php';
require_once __DIR__ . '/../services/Privileged.php';
require_once __DIR__ . '/../services/Groups.php';

// Action sensible : rôle admin + mode administrateur actif
Auth::requireAdminMode();

$uid = (int) $_SESSION['user']['id'];
$message = '';
$success = false;

if (empty($_SESSION['csrf_primary_group'])) {
    $_SESSION['csrf_primary_group'] = bin2hex(random_bytes(32));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($_SESSION['csrf_primary_group'], $token)) {
        Audit::log($uid, 'GROUPE_PRINCIPAL_CSRF_INVALIDE', 'ECHEC');
        http_response_code(403);
        exit('Requête refusée : jeton CSRF invalide.');
    }

    $login  = $_POST['login'] ?? '';
    $groupe = $_POST['groupe'] ?? '';
    $cible  = (is_string($login) ? substr(trim($login), 0, 60) : '?')
            . ' -> ' . (is_string($groupe) ? substr(trim($groupe), 0, 40) : '?');

    if (!is_string($login) || !preg_match('/\A[a-z][a-z0-9_-]{2,31}\z/', $login)) {
        $message = 'Login invalide.';
        Audit::log($uid, 'CHANGEMENT_GROUPE_PRINCIPAL', 'ECHEC', $cible);
    } elseif (!is_string($groupe) || !in_array($groupe, Groups::liste(), true)) {
        $message = 'Groupe refusé : il n\'est pas géré par OpsPanel.';
        Audit::log($uid, 'CHANGEMENT_GROUPE_PRINCIPAL', 'ECHEC', $cible);
    } else {
        $res = Privileged::run('set_primary_group', [$login, $groupe]);

        if ($res['code'] === 0 && $res['stdout'] === 'OK') {
            $success = true;
            $message = 'Groupe principal mis à jour et vérifié.';
        } else {
            $message = match ($res['code']) {
                2 => 'Login ou nom de groupe invalide.',
                3 => 'Utilisateur introuvable.',
                4 => 'Groupe introuvable.',
                7 => 'Refusé : compte ou groupe système.',
                9 => 'Échec de vérification du groupe principal après modification.',
                default => 'Erreur technique lors du changement de groupe principal.',
            };
            error_log('OpsPanel setPrimaryGroup échec code=' . $res['code'] . ' stderr=' . $res['stderr']);
        }

        Audit::log($uid, 'CHANGEMENT_GROUPE_PRINCIPAL', $success ? 'SUCCES' : 'ECHEC', $cible);
    }

    $_SESSION['csrf_primary_group'] = bin2hex(random_bytes(32));
}
?>

<h1>Changer le groupe principal d'un utilisateur</h1>

<p>Action sensible : nécessite le mode administrateur actif.</p>

<form method="POST">
    <input type="hidden" name="csrf_token"
           value="<?= htmlspecialchars($_SESSION['csrf_primary_group'], ENT_QUOTES, 'UTF-8') ?>">

    <label>Login Linux :</label>
    <input type="text" name="login" minlength="3" maxlength="32"
           pattern="[a-z][a-z0-9_-]{2,31}" required>
    <br><br>

    <label>Nouveau groupe principal :</label>
    <select name="groupe" required>
        <?php foreach (Groups::liste() as $g): ?>
            <option value="<?= htmlspecialchars($g, ENT_QUOTES, 'UTF-8') ?>">
                <?= htmlspecialchars($g, ENT_QUOTES, 'UTF-8') ?>
            </option>
        <?php endforeach; ?>
    </select>
    <br><br>

    <button type="submit">Changer le groupe principal</button>
</form>

<?php if ($message !== ''): ?>
    <p><?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?></p>
<?php endif; ?>

<p><a href="index.php?action=admin">Retour à l'administration</a></p>
