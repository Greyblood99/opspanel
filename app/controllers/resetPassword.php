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
?>

<h1>Réinitialiser un mot de passe Linux</h1>

<form method="POST">
    <input type="hidden" name="csrf_token"
           value="<?= htmlspecialchars($_SESSION['csrf_reset_password'], ENT_QUOTES, 'UTF-8') ?>">

    <label>Login :</label>
    <input type="text" name="login" minlength="3" maxlength="32" required>
    <br><br>

    <label>Nouveau mot de passe (10 caractères minimum) :</label>
    <input type="password" name="password" minlength="10" required>
    <br><br>

    <label>Confirmer le mot de passe :</label>
    <input type="password" name="password2" minlength="10" required>
    <br><br>

    <button type="submit">Réinitialiser</button>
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
