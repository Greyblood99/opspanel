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
?>

<h1>Supprimer un utilisateur Linux</h1>

<p>Le dossier personnel est supprimé avec le compte.</p>

<form method="POST">
    <input type="hidden" name="csrf_token"
           value="<?= htmlspecialchars($_SESSION['csrf_delete_user'], ENT_QUOTES, 'UTF-8') ?>">

    <label>Login à supprimer :</label>
    <input type="text" name="login" required>
    <br><br>

    <label>Ressaisir le login pour confirmer :</label>
    <input type="text" name="confirm" required>
    <br><br>

    <button type="submit">Supprimer définitivement</button>
</form>

<?php if ($message !== ''): ?>
    <p><?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?></p>
<?php endif; ?>

<p><a href="index.php?action=admin">Retour à l'administration</a></p>
