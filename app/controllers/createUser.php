<?php

require_once __DIR__ . '/../services/Auth.php';
require_once __DIR__ . '/../services/Audit.php';

function opspanelSendCreateUser(string $login, string $password): array
{
    $socketPath = 'unix:///run/opspanel/admin.sock';
    $fp = @stream_socket_client($socketPath, $errno, $errstr, 5);
    if ($fp === false) {
        return ['ok' => false, 'error' => "SOCKET_INDISPONIBLE ($errno)"];
    }

    stream_set_timeout($fp, 15);
    $payload = json_encode([
        'action' => 'create_user',
        'login' => $login,
        'password' => $password,
    ], JSON_THROW_ON_ERROR) . "\n";

    fwrite($fp, $payload);
    $line = fgets($fp, 8192);
    fclose($fp);

    if ($line === false || trim($line) === '') {
        return ['ok' => false, 'error' => 'REPONSE_VIDE'];
    }

    $decoded = json_decode(trim($line), true);
    if (!is_array($decoded)) {
        return ['ok' => false, 'error' => 'JSON_INVALIDE'];
    }

    return $decoded;
}

Auth::requireRole(3);

$message = '';
$success = false;

// Génération du jeton CSRF
if (empty($_SESSION['csrf_create_user'])) {
    $_SESSION['csrf_create_user'] = bin2hex(random_bytes(32));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token = $_POST['csrf_token'] ?? '';

    if (
        !is_string($token) ||
        !hash_equals($_SESSION['csrf_create_user'], $token)
    ) {
        Audit::log(
            $_SESSION['user']['id'] ?? null,
            'CREATION_UTILISATEUR_CSRF_INVALIDE',
            'ECHEC'
        );
        http_response_code(403);
        exit('Requête refusée : jeton CSRF invalide.');
    }

    $username = $_POST['username'] ?? '';
    $password = $_POST['password'] ?? '';
    $cibleUser = is_string($username) ? substr(trim($username), 0, 100) : null;

    // Validation stricte du login
    if (
        !is_string($username) ||
        !preg_match('/\A[a-z][a-z0-9_-]{2,31}\z/', $username)
    ) {
        $message = 'Nom utilisateur invalide.';
        Audit::log(
            $_SESSION['user']['id'] ?? null,
            'CREATION_UTILISATEUR_LINUX',
            'ECHEC',
            $cibleUser
        );
    }

    // Validation du mot de passe
    elseif (
        !is_string($password) ||
        $password === '' ||
        strlen($password) > 1024 ||
        strpbrk($password, "\r\n\0") !== false
    ) {
        $message = 'Mot de passe invalide.';
        Audit::log(
            $_SESSION['user']['id'] ?? null,
            'CREATION_UTILISATEUR_LINUX',
            'ECHEC',
            $cibleUser
        );
    }

    else {

        $resp = opspanelSendCreateUser($username, $password);
        $exitCode = isset($resp['code']) && is_int($resp['code']) ? $resp['code'] : 1;
        $output = isset($resp['stdout']) && is_string($resp['stdout']) ? $resp['stdout'] : '';
        $errors = isset($resp['stderr']) && is_string($resp['stderr']) ? $resp['stderr'] : '';
        $sockErr = isset($resp['error']) && is_string($resp['error']) ? $resp['error'] : '';

        error_log(
            'OpsPanel createUser : code=' . $exitCode .
            ' err=' . trim($sockErr) .
            ' stderr=' . trim($errors) .
            ' stdout=' . trim($output)
        );

        if (!empty($resp['ok']) && $exitCode === 0 && trim($output) === 'OK') {
            $success = true;
            $message = 'Utilisateur Linux créé avec succès.';
        } else {
            if ($sockErr !== '') {
                $message = 'Erreur de communication avec le service système.';
            } else {
                switch ($exitCode) {
                    case 2:
                        $message = 'Login invalide.';
                        break;
                    case 3:
                        $message = 'Utilisateur déjà existant.';
                        break;
                    case 4:
                        $message = 'Mot de passe vide.';
                        break;
                    default:
                        $message = 'Erreur technique lors de la création.';
                }
            }

            error_log(
                'OpsPanel createUser : échec code ' . $exitCode
            );
        }

        // Journalisation
        Audit::log(
            $_SESSION['user']['id'] ?? null,
            'CREATION_UTILISATEUR_LINUX',
            $success ? 'SUCCES' : 'ECHEC',
            $cibleUser
        );
    }

    // Renouvellement du jeton CSRF
    $_SESSION['csrf_create_user'] = bin2hex(random_bytes(32));
}
?>

<h1>Créer un utilisateur Linux</h1>

<form method="POST">

    <input
        type="hidden"
        name="csrf_token"
        value="<?= htmlspecialchars(
            $_SESSION['csrf_create_user'],
            ENT_QUOTES,
            'UTF-8'
        ) ?>"
    >

    <label>Nom d'utilisateur Linux :</label>

    <input
        type="text"
        name="username"
        minlength="3"
        maxlength="32"
        pattern="[a-z][a-z0-9_-]{2,31}"
        required
    >

    <br><br>

    <label>Mot de passe initial :</label>

    <input
        type="password"
        name="password"
        required
    >

    <br><br>

    <button type="submit">
        Créer l'utilisateur
    </button>

</form>

<?php if ($message !== ''): ?>

    <p>
        <?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?>
    </p>

<?php endif; ?>

<p>
    <a href="index.php?action=admin">
        Retour à l'administration
    </a>
</p>
