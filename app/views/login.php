<?php
$pageTitle = 'Connexion';
require __DIR__ . '/partials/header.php';
?>
<main class="ops-login-wrapper">
    <div class="card ops-login-card">
        <div class="card-body p-4 p-sm-5">
            <div class="mb-4 text-center">
                <span class="badge text-bg-primary mb-2">EXPERTY · SRV-OPS01</span>
                <h1 class="h3 fw-bold mb-1">Connexion OpsPanel</h1>
                <p class="text-secondary small mb-0">Administration déléguée du serveur Linux</p>
            </div>

            <?php if (!empty($error)): ?>
                <div class="alert alert-danger py-2" role="alert">
                    <?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?>
                </div>
            <?php endif; ?>

            <form method="POST">
                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?= htmlspecialchars($_SESSION['csrf_login'] ?? '', ENT_QUOTES, 'UTF-8') ?>"
                >

                <div class="mb-3">
                    <label for="login" class="form-label fw-medium">Identifiant OpsPanel</label>
                    <input
                        id="login"
                        type="text"
                        name="login"
                        class="form-control form-control-lg"
                        placeholder="Login"
                        autocomplete="username"
                        required
                    >
                </div>

                <div class="mb-4">
                    <label for="password" class="form-label fw-medium">Mot de passe</label>
                    <input
                        id="password"
                        type="password"
                        name="password"
                        class="form-control form-control-lg"
                        placeholder="Mot de passe"
                        autocomplete="current-password"
                        required
                    >
                </div>

                <button type="submit" class="btn btn-primary btn-lg w-100 fw-semibold">
                    Connexion
                </button>
            </form>
        </div>
    </div>
</main>
<?php require __DIR__ . '/partials/footer.php'; ?>
