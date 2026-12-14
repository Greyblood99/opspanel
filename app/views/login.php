<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>OpsPanel</title>
</head>
<body>

<h1>Connexion OpsPanel</h1>

<?php if (!empty($error)): ?>
    <p><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
<?php endif; ?>

<form method="POST">
    <input
        type="hidden"
        name="csrf_token"
        value="<?= htmlspecialchars($_SESSION['csrf_login'] ?? '', ENT_QUOTES, 'UTF-8') ?>"
    >

    <input
        type="text"
        name="login"
        placeholder="Login"
        required
    >

    <br><br>

    <input
        type="password"
        name="password"
        placeholder="Mot de passe"
        required
    >

    <br><br>

    <button type="submit">
        Connexion
    </button>
</form>

</body>
</html>
