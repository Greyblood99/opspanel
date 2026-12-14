<?php

require_once __DIR__.'/../services/Auth.php';

Auth::requireRole(3);

echo "<h1>Espace Administrateur</h1>";
echo "<p>Accès autorisé.</p>";
echo '<p>
<a href="index.php?action=createUser">
Créer utilisateur Linux
</a>
</p>';

echo '<p>
<a href="index.php?action=users">
Liste utilisateurs Linux
</a>
</p>';