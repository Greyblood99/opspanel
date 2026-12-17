<?php

$actif = Auth::adminModeActive();
$pageTitle = 'Administration';
require __DIR__ . '/../views/partials/header.php';
?>

<div class="d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-3 mb-4">
    <div>
        <h1 class="h3 fw-bold mb-1">Espace Administrateur</h1>
        <p class="text-secondary mb-0">Gestion complète des comptes, groupes, processus et journaux d'audit.</p>
    </div>
</div>

<?php if ($actif): ?>
    <div class="alert alert-warning d-flex justify-content-between align-items-center mb-4" role="status">
        <div>
            <strong>Mode administrateur actif :</strong> encore <strong><?= (int) Auth::adminModeRemaining() ?></strong> secondes pour les opérations sensibles.
        </div>
    </div>
<?php else: ?>
    <div class="alert alert-secondary d-flex flex-column flex-sm-row justify-content-between align-items-sm-center gap-2 mb-4" role="status">
        <div>
            <strong>Mode administrateur inactif.</strong> Les actions sensibles (suppression de compte, groupe principal, arrêt de processus, suppression récursive) sont verrouillées.
        </div>
        <a href="index.php?action=adminMode" class="btn btn-sm btn-warning fw-semibold text-nowrap">L'activer</a>
    </div>
<?php endif; ?>

<div class="row g-3">
    <div class="col-md-6 col-lg-4">
        <div class="ops-card ops-card-hover p-4 h-100 d-flex flex-column">
            <h2 class="h5 fw-semibold mb-2">Comptes Linux</h2>
            <p class="text-secondary small mb-3">Créer, consulter, réinitialiser le mot de passe ou supprimer un compte Linux non système.</p>
            <div class="d-grid gap-2 mt-auto">
                <a class="btn btn-outline-primary btn-sm" href="index.php?action=createUser">Créer utilisateur Linux</a>
                <a class="btn btn-outline-primary btn-sm" href="index.php?action=resetPassword">Réinitialiser un mot de passe</a>
                <a class="btn btn-outline-secondary btn-sm" href="index.php?action=users">Liste utilisateurs Linux</a>
                <a class="btn btn-outline-danger btn-sm" href="index.php?action=deleteUser">Supprimer un utilisateur Linux</a>
            </div>
        </div>
    </div>

    <div class="col-md-6 col-lg-4">
        <div class="ops-card ops-card-hover p-4 h-100 d-flex flex-column">
            <h2 class="h5 fw-semibold mb-2">Groupes Linux</h2>
            <p class="text-secondary small mb-3">Gérer les groupes autorisés dans <code class="ops-mono">groups.allowed</code> et les appartenances des utilisateurs.</p>
            <div class="d-grid gap-2 mt-auto">
                <a class="btn btn-outline-primary btn-sm" href="index.php?action=createGroup">Créer un groupe</a>
                <a class="btn btn-outline-primary btn-sm" href="index.php?action=addToGroup">Ajouter à un groupe (secondaire)</a>
                <a class="btn btn-outline-danger btn-sm" href="index.php?action=setPrimaryGroup">Changer le groupe principal (mode admin)</a>
            </div>
        </div>
    </div>

    <div class="col-md-6 col-lg-4">
        <div class="ops-card ops-card-hover p-4 h-100 d-flex flex-column">
            <h2 class="h5 fw-semibold mb-2">Système &amp; Audit</h2>
            <p class="text-secondary small mb-3">Superviser la machine, arrêter un processus qui s'emballe ou consulter les journaux de sécurité.</p>
            <div class="d-grid gap-2 mt-auto">
                <a class="btn btn-outline-primary btn-sm" href="index.php?action=dashboard">Tableau de bord</a>
                <a class="btn btn-outline-danger btn-sm" href="index.php?action=killProcess">Arrêter un processus (mode admin)</a>
                <a class="btn btn-outline-dark btn-sm" href="index.php?action=auditLogs">Consulter le journal d'audit</a>
                <a class="btn btn-outline-secondary btn-sm" href="index.php?action=files">Gestionnaire de fichiers</a>
                <a class="btn btn-outline-secondary btn-sm" href="index.php?action=terminal">Invite de commande</a>
            </div>
        </div>
    </div>
</div>

<?php require __DIR__ . '/../views/partials/footer.php'; ?>
