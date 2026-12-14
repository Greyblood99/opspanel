<?php

if(!isset($_SESSION['user']))
    {
    header('Location:index.php?action=login');
    exit;
    }
$user = $_SESSION['user'];

$hostname = gethostname();
$uptime = shell_exec('uptime -p');
$memory = shell_exec('free -h');
$disk = shell_exec('df -h /');

?>
<p>
<a href="index.php?action=admin">Administration</a></p>

<h1>Bienvenue <?= htmlspecialchars($user['login']) ?></h1>

<p>
    <a href="index.php?action=logout">
        Déconnexion
    </a>
</p>

<h2>Informations système</h2>

<p><strong>Serveur :</strong> <?= $hostname ?></p>

<h3>Uptime</h3>

<pre><?= $uptime ?></pre>

<h3>Mémoire</h3>

<pre><?= $memory ?></pre>

<h3>Espace disque</h3>

<pre><?= $disk ?></pre>
