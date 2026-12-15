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
?>

<h1>Activer le mode administrateur</h1>

<p>Ressaisis ton mot de passe OpsPanel. Le mode reste actif
<?= (int) (Auth::ADMIN_MODE_DUREE / 60) ?> minutes, puis retombe tout seul.</p>

<form method="POST">
    <input type="hidden" name="csrf_token"
           value="<?= htmlspecialchars($_SESSION['csrf_admin_mode'], ENT_QUOTES, 'UTF-8') ?>">
    <input type="password" name="password" placeholder="Mot de passe" required>
    <br><br>
    <button type="submit">Activer</button>
</form>

<?php if ($message !== ''): ?>
    <p><?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?></p>
<?php endif; ?>

<p><a href="index.php?action=admin">Retour à l'administration</a></p>
