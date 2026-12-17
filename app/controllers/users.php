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
$pageTitle = 'Utilisateurs Linux';
require __DIR__ . '/../views/partials/header.php';
?>

<div class="d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-2 mb-4">
    <div>
        <h1 class="h3 fw-bold mb-1">Utilisateurs Linux (<code class="ops-mono">/etc/passwd</code>)</h1>
        <p class="text-secondary small mb-0">Les comptes avec <code class="ops-mono">UID &lt; 1000</code> sont des comptes système protégés (RG08).</p>
    </div>
    <div class="d-flex gap-2">
        <a class="btn btn-outline-secondary btn-sm" href="index.php?action=admin">Administration</a>
        <a class="btn btn-outline-primary btn-sm" href="index.php?action=dashboard">Tableau de bord</a>
    </div>
</div>

<div class="ops-card overflow-hidden">
    <div class="table-responsive">
        <table class="table table-hover ops-table mb-0">
            <thead>
                <tr>
                    <th>Nom</th>
                    <th>UID</th>
                    <th>GID</th>
                    <th>Type</th>
                    <th>Dossier personnel</th>
                    <th>Shell</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($rows as $r): ?>
                <?php $uidNum = (int) $r['uid']; $isHuman = ($uidNum >= 1000 && $uidNum < 65534); ?>
                <tr>
                    <td class="ops-mono fw-semibold"><?= $h($r['name']) ?></td>
                    <td class="ops-mono"><?= $h($r['uid']) ?></td>
                    <td class="ops-mono"><?= $h($r['gid']) ?></td>
                    <td>
                        <span class="badge <?= $isHuman ? 'text-bg-primary' : 'text-bg-light border text-secondary' ?>">
                            <?= $isHuman ? 'Utilisateur' : 'Système' ?>
                        </span>
                    </td>
                    <td><code class="ops-mono"><?= $h($r['home']) ?></code></td>
                    <td><code class="ops-mono"><?= $h($r['shell']) ?></code></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<?php require __DIR__ . '/../views/partials/footer.php'; ?>
