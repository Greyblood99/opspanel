<?php

$lines = @file('/etc/passwd', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
$rows = [];

foreach ($lines as $line) {
    $parts = explode(':', $line);
    if (count($parts) >= 7) {
        $rows[] = [
            'name' => $parts[0],
            'uid' => $parts[2],
            'gid' => $parts[3],
            'home' => $parts[5],
            'shell' => $parts[6],
        ];
    }
}

$h = static fn(mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8');
?>
<p><a href="index.php?action=admin">Retour à l'administration</a> | <a href="index.php?action=dashboard">Tableau de bord</a></p>

<h1>Utilisateurs Linux</h1>

<table border="1" cellpadding="5" cellspacing="0">
    <thead>
        <tr>
            <th>Nom</th>
            <th>UID</th>
            <th>GID</th>
            <th>Dossier personnel</th>
            <th>Shell</th>
        </tr>
    </thead>
    <tbody>
    <?php foreach ($rows as $r): ?>
        <tr>
            <td><?= $h($r['name']) ?></td>
            <td><?= $h($r['uid']) ?></td>
            <td><?= $h($r['gid']) ?></td>
            <td><code><?= $h($r['home']) ?></code></td>
            <td><code><?= $h($r['shell']) ?></code></td>
        </tr>
    <?php endforeach; ?>
    </tbody>
</table>
