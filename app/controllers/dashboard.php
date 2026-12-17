<?php

$user = $_SESSION['user'];
$releveAt = (new DateTimeImmutable('now'))->format('Y-m-d H:i:s');

// Charge système et uptime depuis /proc
$loadavgRaw = @file_get_contents('/proc/loadavg') ?: '';
$loadParts = preg_split('/\s+/', trim($loadavgRaw), -1, PREG_SPLIT_NO_EMPTY) ?: [];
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
$pageTitle = 'Tableau de bord';
require __DIR__ . '/../views/partials/header.php';
$memAlert = $memUsedPct > 80.0;
?>

<div class="d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-2 mb-4">
    <div>
        <h1 class="h3 fw-bold mb-1">Tableau de bord système — <span class="ops-mono"><?= $h(gethostname()) ?></span></h1>
        <p class="text-secondary small mb-0">
            Relevé du <?= $h($releveAt) ?> (utilisateur : <?= $h($user['login']) ?>)
        </p>
    </div>
    <div class="d-flex flex-wrap align-items-center gap-2">
        <a class="btn btn-sm btn-outline-primary" href="index.php?action=dashboard<?= $autoRefresh ? '' : '&auto=0' ?>">Actualiser</a>
        <?php if ($autoRefresh): ?>
            <a class="btn btn-sm btn-outline-secondary" href="index.php?action=dashboard&auto=0">Pause rafraîchissement (15 s)</a>
        <?php else: ?>
            <a class="btn btn-sm btn-success" href="index.php?action=dashboard">Activer rafraîchissement (15 s)</a>
        <?php endif; ?>
    </div>
</div>

<!-- Cartes KPI -->
<div class="row g-3 mb-4">
    <div class="col-sm-6 col-lg-3">
        <div class="ops-card p-3 h-100">
            <div class="ops-kpi-label mb-1">Uptime</div>
            <div class="ops-kpi-value ops-mono"><?= $h($uptimeFormatted) ?></div>
        </div>
    </div>
    <div class="col-sm-6 col-lg-3">
        <div class="ops-card p-3 h-100">
            <div class="ops-kpi-label mb-1">Charge moyenne (1m / 5m / 15m)</div>
            <div class="ops-kpi-value ops-mono fs-5"><?= $h("$load1 / $load5 / $load15") ?></div>
        </div>
    </div>
    <div class="col-sm-6 col-lg-3">
        <div class="ops-card p-3 h-100 <?= $memAlert ? 'border-danger' : '' ?>">
            <div class="ops-kpi-label mb-1">Mémoire utilisée (MemAvailable)</div>
            <div class="ops-kpi-value <?= $memAlert ? 'text-danger' : '' ?>">
                <?= $h($memUsedPct) ?> %<?= $memAlert ? ' [> 80%]' : '' ?>
            </div>
            <div class="progress mt-2" style="height: 6px;">
                <div class="progress-bar <?= $memAlert ? 'bg-danger' : 'bg-primary' ?>" role="progressbar" style="width: <?= min(100, max(0, (float) $memUsedPct)) ?>%"></div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-lg-3">
        <div class="ops-card p-3 h-100">
            <div class="ops-kpi-label mb-1">Sessions actives (who)</div>
            <div class="ops-kpi-value"><?= count($loggedUsers) ?></div>
        </div>
    </div>
</div>

<div class="row g-4 mb-4">
    <div class="col-lg-6">
        <div class="ops-card p-4 h-100">
            <h2 class="h5 fw-semibold mb-3">Détails mémoire</h2>
            <ul class="list-group list-group-flush">
                <li class="list-group-item d-flex justify-content-between px-0">
                    <span>Totale</span>
                    <strong class="ops-mono"><?= $h($fmtGib($memTotalKb)) ?></strong>
                </li>
                <li class="list-group-item d-flex justify-content-between px-0">
                    <span>Disponible (<code class="ops-mono">MemAvailable</code>)</span>
                    <strong class="ops-mono text-success"><?= $h($fmtGib($memAvailKb)) ?></strong>
                </li>
                <li class="list-group-item d-flex justify-content-between px-0">
                    <span>Libre brute (<code class="ops-mono">MemFree</code>)</span>
                    <strong class="ops-mono text-secondary"><?= $h($fmtGib($memFreeKb)) ?></strong>
                </li>
            </ul>
        </div>
    </div>

    <div class="col-lg-6">
        <div class="ops-card p-4 h-100">
            <h2 class="h5 fw-semibold mb-3">Sessions actives (<code class="ops-mono">who</code>)</h2>
            <?php if ($loggedUsers === []): ?>
                <p class="text-secondary mb-0">Aucune session interactive ouverte.</p>
            <?php else: ?>
                <ul class="list-group list-group-flush">
                    <?php foreach ($loggedUsers as $uLine): ?>
                        <li class="list-group-item px-0"><code class="ops-mono"><?= $h($uLine) ?></code></li>
                    <?php endforeach; ?>
                </ul>
            <?php endif; ?>
        </div>
    </div>
</div>

<div class="ops-card overflow-hidden mb-4">
    <div class="p-3 border-bottom bg-light-subtle">
        <h2 class="h5 fw-semibold mb-0">Espace disque par partition</h2>
    </div>
    <div class="table-responsive">
        <table class="table table-hover ops-table mb-0">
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
                <tr class="<?= $high ? 'table-danger fw-semibold' : '' ?>">
                    <td class="ops-mono"><?= $h($p['mount']) ?></td>
                    <td><code class="ops-mono"><?= $h($p['device']) ?></code></td>
                    <td><span class="badge text-bg-light border"><?= $h($p['fstype']) ?></span></td>
                    <td class="ops-mono"><?= $h($fmtGib($p['used_kb'])) ?></td>
                    <td class="ops-mono"><?= $h($fmtGib($p['avail_kb'])) ?></td>
                    <td>
                        <span class="badge <?= $high ? 'text-bg-danger' : 'text-bg-success' ?>">
                            <?= $h($p['use_pct']) ?> %<?= $high ? ' [> 80%]' : '' ?>
                        </span>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<div class="ops-card overflow-hidden mb-4">
    <div class="p-3 border-bottom d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-2">
        <h2 class="h5 fw-semibold mb-0">Top 20 processus (triés par % mémoire)</h2>
        <?php if ($isAdmin): ?>
            <form method="GET" action="index.php" class="d-flex align-items-center gap-2">
                <input type="hidden" name="action" value="killProcess">
                <label for="direct-pid" class="small text-secondary text-nowrap mb-0">PID manuel :</label>
                <input id="direct-pid" type="number" name="pid" min="2" step="1" class="form-control form-control-sm" style="width: 110px;" placeholder="ex: 1234" required>
                <button type="submit" class="btn btn-sm btn-outline-danger text-nowrap">Inspecter / Arrêter</button>
            </form>
        <?php endif; ?>
    </div>
    <div class="table-responsive">
        <table class="table table-hover ops-table mb-0">
            <thead>
                <tr>
                    <th>PID</th>
                    <th>Utilisateur</th>
                    <th>% CPU</th>
                    <th>% MÉM</th>
                    <th>Commande</th>
                    <?php if ($isAdmin): ?>
                        <th class="text-end">Action</th>
                    <?php endif; ?>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($procs as $pr): ?>
                <tr>
                    <td class="ops-mono"><?= $h($pr['pid']) ?></td>
                    <td><?= $h($pr['user']) ?></td>
                    <td class="ops-mono"><?= $h($pr['cpu']) ?></td>
                    <td class="ops-mono"><?= $h($pr['mem']) ?></td>
                    <td><code class="ops-mono"><?= $h($pr['comm']) ?></code></td>
                    <?php if ($isAdmin): ?>
                        <td class="text-end">
                            <a class="btn btn-sm btn-outline-danger" href="index.php?action=killProcess&pid=<?= $h($pr['pid']) ?>">Arrêter</a>
                        </td>
                    <?php endif; ?>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<?php require __DIR__ . '/../views/partials/footer.php'; ?>
