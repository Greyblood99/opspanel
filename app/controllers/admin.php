<?php

$actif = Auth::adminModeActive();
?>

<h1>Espace Administrateur</h1>

<?php if ($actif): ?>
    <p>Mode administrateur actif : encore <?= (int) Auth::adminModeRemaining() ?> secondes.</p>
<?php else: ?>
    <p>Mode administrateur inactif.
       <a href="index.php?action=adminMode">L'activer</a></p>
<?php endif; ?>

<p><a href="index.php?action=createUser">Créer utilisateur Linux</a></p>
<p><a href="index.php?action=deleteUser">Supprimer un utilisateur Linux</a></p>
<p><a href="index.php?action=resetPassword">Réinitialiser un mot de passe</a></p>
<p><a href="index.php?action=createGroup">Créer un groupe</a></p>
<p><a href="index.php?action=addToGroup">Ajouter à un groupe (secondaire)</a></p>
<p><a href="index.php?action=setPrimaryGroup">Changer le groupe principal (mode admin)</a></p>
<p><a href="index.php?action=users">Liste utilisateurs Linux</a></p>
<p><a href="index.php?action=killProcess">Arrêter un processus (mode admin)</a></p>
<p><a href="index.php?action=auditLogs">Consulter le journal d'audit</a></p>
<p><a href="index.php?action=files">Gestionnaire de fichiers</a></p>
<p><a href="index.php?action=terminal">Invite de commande</a></p>
<p><a href="index.php?action=dashboard">Tableau de bord</a></p>
<p><a href="index.php?action=logout">Déconnexion</a></p>
