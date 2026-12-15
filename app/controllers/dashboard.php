<?php

$user = $_SESSION['user'];
$releveAt = (new DateTimeImmutable('now'))->format('Y-m-d H:i:s');

// Charge système et uptime depuis /proc
$loadavgRaw = @file_get_contents('/proc/loadavg') ?: '';
$loadParts = preg_split('/\s+/', trim($loadavgRaw));
$load1 = $loadParts[0] ?? 'N/A';
$load5 = $loadParts[1] ?? 'N/A';
$load15 = $loadParts[2] ?? 'N/A';

$uptimeRaw = @file_get_contents('/proc/uptime') ?: '';
$uptimeSec = (int) floor((float) (explode(' ', trim($uptimeRaw))[0] ?? 0));
$days = intdiv($uptimeSec, 86400);
$hours = intdiv($uptimeSec % 86400, 3600);
$mins = intdiv($uptimeSec % 3600, 60);
$uptimeFormatted = sprintf('%dj %02dh %02dm', $days, $hours, $mins);

// Mémoire : distinguer "disponible" (MemAvailable) et "libre" (MemFree) depuis /proc/meminfo
$meminfo = [];
foreach (file('/proc/meminfo', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
    if (preg_match('/^([A-Za-z0-9_()]+):\s+(\d+)\s+kB$/', $line, $m)) {
        $meminfo[$m[1]] = (int) $m[2];
    }
}
$memTotalKb = $meminfo['MemTotal'] ?? 0;
$memFreeKb = $meminfo['MemFree'] ?? 0;
$memAvailKb = $meminfo['MemAvailable'] ?? 0;
$memUsedPct = $memTotalKb > 0 ? round((($memTotalKb - $memAvailKb) / $memTotalKb) * 100, 1) : 0.0;

$fmtGib = static fn(int $kb): string => number_format($kb / 1048576, 2, '.', ' ') . ' GiB';

// Espace disque par partition (df -PT avec format stable)
$partitions = [];
$dfLines = explode("\n", trim((string) shell_exec('df -PT -x tmpfs -x devtmpfs -x squashfs 2>/dev/null')));
array_shift($dfLines);
foreach ($dfLines as $line) {
    $cols = preg_split('/\s+/', trim($line));
    if (count($cols) >= 7) {
        $usePct = (float) rtrim($cols[5], '%');
        $partitions[] = [
            'device' => $cols[0],
            'fstype' => $cols[1],
            'size_kb' => (int) $cols[2],
            'used_kb' => (int) $cols[3],
            'avail_kb' => (int) $cols[4],
            'use_pct' => $usePct,
            'mount' => $cols[6],
        ];
    }
}

// Utilisateurs connectés (who)
$loggedUsers = array_values(array_filter(
    array_map('trim', explode("\n", (string) shell_exec('who 2>/dev/null'))),
    static fn(string $l): bool => $l !== ''
));

// Top 20 processus les plus gourmands en mémoire/CPU (ps -eo pid,user,%cpu,%mem,comm --sort=-%mem)
$procs = [];
$psLines = explode("\n", trim((string) shell_exec('ps -eo pid,user,%cpu,%mem,comm --sort=-%mem 2>/dev/null')));
array_shift($psLines);
foreach (array_slice($psLines, 0, 20) as $line) {
    $cols = preg_split('/\s+/', trim($line), 5);
    if (count($cols) === 5) {
        $procs[] = [
            'pid' => $cols[0],
            'user' => $cols[1],
            'cpu' => $cols[2],
            'mem' => $cols[3],
            'comm' => $cols[4],
        ];
    }
}

$autoRefresh = ($_GET['auto'] ?? '1') !== '0';
$isAdmin = ((int) ($user['role_id'] ?? 0)) === 3;
$h = static fn(mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>Tableau de bord — OpsPanel</title>
    <?php if ($autoRefresh): ?>
        <meta http-equiv="refresh" content="15">
    <?php endif; ?>
</head>
<body>
<p>
    <?php if ($isAdmin): ?>
        <a href="index.php?action=admin">Administration</a> |
    <?php else: ?>
        <a href="index.php?action=createUser">Créer un utilisateur</a> |
        <a href="index.php?action=resetPassword">Réinitialiser un mot de passe</a> |
        <a href="index.php?action=addToGroup">Ajouter à un groupe</a> |
    <?php endif; ?>
    <a href="index.php?action=files">Gestionnaire de fichiers</a> |
    <a href="index.php?action=terminal">Invite de commande</a> |
    <a href="index.php?action=logout">Déconnexion</a>
</p>

<h1>Tableau de bord système — <?= $h(gethostname()) ?></h1>
<p>
    <small>Relevé du <?= $h($releveAt) ?> (utilisateur : <?= $h($user['login']) ?>)</small>
    —
    <a href="index.php?action=dashboard<?= $autoRefresh ? '' : '&auto=0' ?>">Actualiser</a>
    |
    <?php if ($autoRefresh): ?>
        <span>Rafraîchissement auto : 15 s (<a href="index.php?action=dashboard&auto=0">Mettre en pause</a>)</span>
    <?php else: ?>
        <span>Rafraîchissement auto en pause (<a href="index.php?action=dashboard">Activer 15 s</a>)</span>
    <?php endif; ?>
</p>

<h2>Charge et disponibilité</h2>
<ul>
    <li><strong>Uptime :</strong> <?= $h($uptimeFormatted) ?></li>
    <li><strong>Charge moyenne (1m / 5m / 15m) :</strong> <?= $h("$load1 / $load5 / $load15") ?></li>
    <li><strong>Sessions actives (who) :</strong> <?= count($loggedUsers) ?>
        <?php if ($loggedUsers !== []): ?>
            <ul>
            <?php foreach ($loggedUsers as $uLine): ?>
                <li><code><?= $h($uLine) ?></code></li>
            <?php endforeach; ?>
            </ul>
        <?php endif; ?>
    </li>
</ul>

<h2>Mémoire</h2>
<?php $memAlert = $memUsedPct > 80.0; ?>
<p style="<?= $memAlert ? 'color:#b00020;font-weight:bold;' : '' ?>">
    Utilisation (basée sur mémoire disponible) : <?= $h($memUsedPct) ?> %<?= $memAlert ? ' [> 80%]' : '' ?>
</p>
<ul>
    <li><strong>Totale :</strong> <?= $h($fmtGib($memTotalKb)) ?></li>
    <li><strong>Disponible (MemAvailable) :</strong> <?= $h($fmtGib($memAvailKb)) ?></li>
    <li><strong>Libre brute (MemFree) :</strong> <?= $h($fmtGib($memFreeKb)) ?></li>
</ul>

<h2>Espace disque par partition</h2>
<table border="1" cellpadding="6" cellspacing="0">
    <thead>
        <tr>
            <th>Point de montage</th>
            <th>Périphérique</th>
            <th>Type</th>
            <th>Utilisé</th>
            <th>Disponible</th>
            <th>Occupation</th>
        </tr>
    </thead>
    <tbody>
    <?php foreach ($partitions as $p): ?>
        <?php $high = $p['use_pct'] > 80.0; ?>
        <tr style="<?= $high ? 'background:#ffe6e6;color:#b00020;font-weight:bold;' : '' ?>">
            <td><?= $h($p['mount']) ?></td>
            <td><code><?= $h($p['device']) ?></code></td>
            <td><?= $h($p['fstype']) ?></td>
            <td><?= $h($fmtGib($p['used_kb'])) ?></td>
            <td><?= $h($fmtGib($p['avail_kb'])) ?></td>
            <td><?= $h($p['use_pct']) ?> %<?= $high ? ' [> 80%]' : '' ?></td>
        </tr>
    <?php endforeach; ?>
    </tbody>
</table>

<h2>Top 20 processus (triés par % mémoire)</h2>
<table border="1" cellpadding="6" cellspacing="0">
    <thead>
        <tr>
            <th>PID</th>
            <th>Utilisateur</th>
            <th>% CPU</th>
            <th>% MÉM</th>
            <th>Commande</th>
            <?php if ($isAdmin): ?>
                <th>Action</th>
            <?php endif; ?>
        </tr>
    </thead>
    <tbody>
    <?php foreach ($procs as $pr): ?>
        <tr>
            <td><?= $h($pr['pid']) ?></td>
            <td><?= $h($pr['user']) ?></td>
            <td><?= $h($pr['cpu']) ?></td>
            <td><?= $h($pr['mem']) ?></td>
            <td><code><?= $h($pr['comm']) ?></code></td>
            <?php if ($isAdmin): ?>
                <td><a href="index.php?action=killProcess&pid=<?= $h($pr['pid']) ?>">Arrêter</a></td>
            <?php endif; ?>
        </tr>
    <?php endforeach; ?>
    </tbody>
</table>

<?php if ($isAdmin): ?>
    <h3>Arrêter un processus par PID (mode administrateur)</h3>
    <form method="GET" action="index.php">
        <input type="hidden" name="action" value="killProcess">
        <label>PID : <input type="number" name="pid" min="2" step="1" required></label>
        <button type="submit">Inspecter / Arrêter</button>
    </form>
<?php endif; ?>
</body>
</html>
