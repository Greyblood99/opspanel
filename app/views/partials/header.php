<?php
$pageTitle = $pageTitle ?? 'OpsPanel';
$autoRefresh = $autoRefresh ?? false;
$currentAction = is_string($_GET['action'] ?? null) ? $_GET['action'] : 'login';
$sessionUser = $_SESSION['user'] ?? null;
$navRole = is_array($sessionUser) ? (int) ($sessionUser['role_id'] ?? 0) : 0;
$navLogin = is_array($sessionUser) ? (string) ($sessionUser['login'] ?? '') : '';
$roleLabel = match ($navRole) {
    3 => 'Administrateur',
    2 => 'Alternant',
    1 => 'Utilisateur',
    default => '',
};
$hHeader = static fn(mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= $hHeader($pageTitle) ?> — OpsPanel</title>
    <?php if ($autoRefresh): ?>
        <meta http-equiv="refresh" content="15">
    <?php endif; ?>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="assets/css/app.css" rel="stylesheet">
</head>
<body>
<?php if (is_array($sessionUser) && $navRole >= 1): ?>
<header>
    <nav class="navbar navbar-expand-lg navbar-dark ops-navbar" aria-label="Navigation principale">
        <div class="container">
            <a class="navbar-brand d-flex align-items-center" href="index.php?action=<?= $navRole >= 2 ? 'dashboard' : 'files' ?>">
                <span class="ops-brand-dot" aria-hidden="true"></span>
                OpsPanel
            </a>
            <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#opsNavbar" aria-controls="opsNavbar" aria-expanded="false" aria-label="Ouvrir le menu">
                <span class="navbar-toggler-icon"></span>
            </button>
            <div class="collapse navbar-collapse" id="opsNavbar">
                <ul class="navbar-nav me-auto mb-2 mb-lg-0 gap-lg-1">
                    <?php if ($navRole >= 2): ?>
                        <li class="nav-item">
                            <a class="nav-link <?= $currentAction === 'dashboard' ? 'active' : '' ?>" href="index.php?action=dashboard">Tableau de bord</a>
                        </li>
                    <?php endif; ?>
                    <li class="nav-item">
                        <a class="nav-link <?= $currentAction === 'files' ? 'active' : '' ?>" href="index.php?action=files">Fichiers</a>
                    </li>
                    <?php if ($navRole >= 2): ?>
                        <li class="nav-item">
                            <a class="nav-link <?= $currentAction === 'terminal' ? 'active' : '' ?>" href="index.php?action=terminal">Invite</a>
                        </li>
                        <li class="nav-item dropdown">
                            <a class="nav-link dropdown-toggle <?= in_array($currentAction, ['createUser', 'resetPassword', 'addToGroup'], true) ? 'active' : '' ?>" href="#" role="button" data-bs-toggle="dropdown" aria-expanded="false">
                                Comptes
                            </a>
                            <ul class="dropdown-menu">
                                <li><a class="dropdown-item" href="index.php?action=createUser">Créer un utilisateur</a></li>
                                <li><a class="dropdown-item" href="index.php?action=resetPassword">Réinitialiser un mot de passe</a></li>
                                <li><a class="dropdown-item" href="index.php?action=addToGroup">Ajouter à un groupe</a></li>
                                <li><hr class="dropdown-divider"></li>
                                <li><a class="dropdown-item" href="index.php?action=changePassword">Changer mon mot de passe</a></li>
                            </ul>
                        </li>
                    <?php endif; ?>
                    <?php if ($navRole === 3): ?>
                        <li class="nav-item">
                            <a class="nav-link <?= in_array($currentAction, ['admin', 'adminMode', 'deleteUser', 'createGroup', 'setPrimaryGroup', 'users', 'killProcess'], true) ? 'active' : '' ?>" href="index.php?action=admin">Administration</a>
                        </li>
                        <li class="nav-item">
                            <a class="nav-link <?= $currentAction === 'auditLogs' ? 'active' : '' ?>" href="index.php?action=auditLogs">Journal d'audit</a>
                        </li>
                    <?php endif; ?>
                    <?php if ($navRole === 1): ?>
                        <li class="nav-item">
                            <a class="nav-link <?= $currentAction === 'changePassword' ? 'active' : '' ?>" href="index.php?action=changePassword">Mon mot de passe</a>
                        </li>
                    <?php endif; ?>
                </ul>

                <div class="d-flex flex-wrap align-items-center gap-2">
                    <?php if ($navRole === 3): ?>
                        <?php if (Auth::adminModeActive()): ?>
                            <span class="badge text-bg-warning text-dark">
                                Mode admin : <?= (int) Auth::adminModeRemaining() ?> s
                            </span>
                        <?php else: ?>
                            <a class="btn btn-sm btn-outline-warning" href="index.php?action=adminMode">Activer mode admin</a>
                        <?php endif; ?>
                    <?php endif; ?>
                    <span class="badge text-bg-secondary">
                        <?= $hHeader($navLogin) ?> · <?= $hHeader($roleLabel) ?>
                    </span>
                    <a class="btn btn-sm btn-outline-light" href="index.php?action=logout">Déconnexion</a>
                </div>
            </div>
        </div>
    </nav>
</header>
<main class="container py-4">
<?php endif; ?>
