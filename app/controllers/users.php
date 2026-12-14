<?php

require_once __DIR__.'/../services/Auth.php';

Auth::requireRole(3);

$users = file('/etc/passwd');

echo '<h1>Utilisateurs Linux</h1>';

echo '<table border="1" cellpadding="5">';

echo '
<tr>
    <th>Nom</th>
    <th>UID</th>
    <th>GID</th>
    <th>Dossier personnel</th>
    <th>Shell</th>
</tr>
';

foreach($users as $line)
{
    $parts = explode(':', trim($line));

    echo '<tr>';

    echo '<td>'.htmlspecialchars($parts[0]).'</td>';
    echo '<td>'.$parts[2].'</td>';
    echo '<td>'.$parts[3].'</td>';
    echo '<td>'.htmlspecialchars($parts[5]).'</td>';
    echo '<td>'.htmlspecialchars($parts[6]).'</td>';

    echo '</tr>';
}

echo '</table>';