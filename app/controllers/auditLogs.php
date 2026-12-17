<?php

require_once __DIR__ . '/../../config/database.php';
require_once __DIR__ . '/../services/Auth.php';

Auth::requireRole(3);

$pdo = Database::getConnection();

// Validation et normalisation des filtres GET
$periode   = is_string($_GET['periode'] ?? null) ? $_GET['periode'] : '';
$dateDebut = is_string($_GET['date_debut'] ?? null) ? trim($_GET['date_debut']) : '';
$dateFin   = is_string($_GET['date_fin'] ?? null) ? trim($_GET['date_fin']) : '';
$acteur    = is_string($_GET['acteur'] ?? null) ? trim($_GET['acteur']) : '';
$typeAct   = is_string($_GET['type_action'] ?? null) ? trim($_GET['type_action']) : '';
$resultat  = is_string($_GET['resultat'] ?? null) ? trim($_GET['resultat']) : '';
$page      = max(1, (int) ($_GET['page'] ?? 1));
$parPage   = 25;

$periodesAutorisees = [
    ''    => 'Toutes les dates',
    '10m' => '10 dernières minutes',
    '1h'  => 'Dernière heure',
    '24h' => 'Dernières 24 heures',
    '7d'  => '7 derniers jours',
];
if (!array_key_exists($periode, $periodesAutorisees)) {
    $periode = '';
}

$resultatsAutorises = ['', 'SUCCES', 'ECHEC'];
if (!in_array($resultat, $resultatsAutorises, true)) {
    $resultat = '';
}

if ($dateDebut !== '' && !preg_match('/\A\d{4}-\d{2}-\d{2}\z/', $dateDebut)) {
    $dateDebut = '';
}
if ($dateFin !== '' && !preg_match('/\A\d{4}-\d{2}-\d{2}\z/', $dateFin)) {
    $dateFin = '';
}

// Listes distinctes pour les menus déroulants (requêtes préparées / statiques sans entrée utilisateur)
$actionsDisponibles = $pdo->query(
    'SELECT DISTINCT action FROM audit_logs WHERE action IS NOT NULL AND action <> "" ORDER BY action ASC'
)->fetchAll(PDO::FETCH_COLUMN);

$acteursDisponibles = $pdo->query(
    'SELECT DISTINCT u.login FROM audit_logs a INNER JOIN users u ON u.id = a.user_id ORDER BY u.login ASC'
)->fetchAll(PDO::FETCH_COLUMN);

// Construction dynamique sécurisée de la clause WHERE (paramètres liés uniquement)
$where  = [];
$params = [];

if ($periode === '10m') {
    $where[] = 'a.created_at >= (NOW() - INTERVAL 10 MINUTE)';
} elseif ($periode === '1h') {
    $where[] = 'a.created_at >= (NOW() - INTERVAL 1 HOUR)';
} elseif ($periode === '24h') {
    $where[] = 'a.created_at >= (NOW() - INTERVAL 24 HOUR)';
} elseif ($periode === '7d') {
    $where[] = 'a.created_at >= (NOW() - INTERVAL 7 DAY)';
}

if ($dateDebut !== '') {
    $where[]  = 'a.created_at >= ?';
    $params[] = $dateDebut . ' 00:00:00';
}
if ($dateFin !== '') {
    $where[]  = 'a.created_at <= ?';
    $params[] = $dateFin . ' 23:59:59';
}

if ($acteur === '__none__') {
    $where[] = 'a.user_id IS NULL';
} elseif ($acteur !== '') {
    $where[]  = 'u.login = ?';
    $params[] = $acteur;
}

if ($typeAct !== '') {
    $where[]  = 'a.action = ?';
    $params[] = $typeAct;
}

if ($resultat !== '') {
    $where[]  = 'a.resultat = ?';
    $params[] = $resultat;
}

$whereSql = $where !== [] ? ('WHERE ' . implode(' AND ', $where)) : '';

// Comptage total pour la pagination
$sqlCount = "SELECT COUNT(*)
             FROM audit_logs a
             LEFT JOIN users u ON u.id = a.user_id
             $whereSql";
$stmtCount = $pdo->prepare($sqlCount);
$stmtCount->execute($params);
$totalLignes = (int) $stmtCount->fetchColumn();
$totalPages  = max(1, (int) ceil($totalLignes / $parPage));
if ($page > $totalPages) {
    $page = $totalPages;
}
$offset = ($page - 1) * $parPage;

// Récupération paginée, triée par date décroissante
$sqlData = "SELECT a.id, a.user_id, u.login AS acteur_login, a.action, a.cible, a.resultat, a.ip, a.created_at
            FROM audit_logs a
            LEFT JOIN users u ON u.id = a.user_id
            $whereSql
            ORDER BY a.created_at DESC, a.id DESC
            LIMIT :limit OFFSET :offset";
$stmtData = $pdo->prepare($sqlData);
foreach ($params as $idx => $val) {
    $stmtData->bindValue($idx + 1, $val, PDO::PARAM_STR);
}
$stmtData->bindValue(':limit', $parPage, PDO::PARAM_INT);
$stmtData->bindValue(':offset', $offset, PDO::PARAM_INT);
$stmtData->execute();
$logs = $stmtData->fetchAll(PDO::FETCH_ASSOC);

$buildPageUrl = static function (int $targetPage) use ($periode, $dateDebut, $dateFin, $acteur, $typeAct, $resultat): string {
    $q = [
        'action'      => 'auditLogs',
        'periode'     => $periode,
        'date_debut'  => $dateDebut,
        'date_fin'    => $dateFin,
        'acteur'      => $acteur,
        'type_action' => $typeAct,
        'resultat'    => $resultat,
        'page'        => $targetPage,
    ];
    return 'index.php?' . http_build_query($q);
};

$h = static fn(mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8');
$pageTitle = 'Journal d\'audit';
require __DIR__ . '/../views/partials/header.php';
?>

<div class="d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-2 mb-4">
    <div>
        <h1 class="h3 fw-bold mb-1">Journal d'audit OpsPanel</h1>
        <p class="text-secondary mb-0">
            Total : <strong><?= $totalLignes ?></strong> événement(s) — Page <?= $page ?> / <?= $totalPages ?> (tri : date décroissante).
        </p>
    </div>
    <div class="d-flex gap-2">
        <a class="btn btn-outline-secondary btn-sm" href="index.php?action=admin">Administration</a>
        <a class="btn btn-outline-primary btn-sm" href="index.php?action=dashboard">Tableau de bord</a>
    </div>
</div>

<div class="ops-card p-3 p-md-4 mb-4">
    <form method="GET" action="index.php" class="row g-3 align-items-end">
        <input type="hidden" name="action" value="auditLogs">

        <div class="col-sm-6 col-md-4 col-lg-2">
            <label for="periode" class="form-label small fw-semibold">Période rapide</label>
            <select id="periode" name="periode" class="form-select form-select-sm">
                <?php foreach ($periodesAutorisees as $k => $label): ?>
                    <option value="<?= $h($k) ?>" <?= $periode === $k ? 'selected' : '' ?>>
                        <?= $h($label) ?>
                    </option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="col-sm-6 col-md-4 col-lg-2">
            <label for="date_debut" class="form-label small fw-semibold">Du</label>
            <input id="date_debut" type="date" name="date_debut" class="form-control form-control-sm" value="<?= $h($dateDebut) ?>">
        </div>

        <div class="col-sm-6 col-md-4 col-lg-2">
            <label for="date_fin" class="form-label small fw-semibold">Au</label>
            <input id="date_fin" type="date" name="date_fin" class="form-control form-control-sm" value="<?= $h($dateFin) ?>">
        </div>

        <div class="col-sm-6 col-md-4 col-lg-2">
            <label for="acteur" class="form-label small fw-semibold">Acteur</label>
            <select id="acteur" name="acteur" class="form-select form-select-sm">
                <option value="">Tous les acteurs</option>
                <option value="__none__" <?= $acteur === '__none__' ? 'selected' : '' ?>>Non authentifié / système</option>
                <?php foreach ($acteursDisponibles as $act): ?>
                    <option value="<?= $h($act) ?>" <?= $acteur === $act ? 'selected' : '' ?>>
                        <?= $h($act) ?>
                    </option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="col-sm-6 col-md-4 col-lg-2">
            <label for="type_action" class="form-label small fw-semibold">Type d'action</label>
            <select id="type_action" name="type_action" class="form-select form-select-sm">
                <option value="">Toutes les actions</option>
                <?php foreach ($actionsDisponibles as $actName): ?>
                    <option value="<?= $h($actName) ?>" <?= $typeAct === $actName ? 'selected' : '' ?>>
                        <?= $h($actName) ?>
                    </option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="col-sm-6 col-md-4 col-lg-2">
            <label for="resultat" class="form-label small fw-semibold">Résultat</label>
            <select id="resultat" name="resultat" class="form-select form-select-sm">
                <option value="">Tous</option>
                <option value="SUCCES" <?= $resultat === 'SUCCES' ? 'selected' : '' ?>>SUCCES</option>
                <option value="ECHEC" <?= $resultat === 'ECHEC' ? 'selected' : '' ?>>ECHEC</option>
            </select>
        </div>

        <div class="col-12 d-flex gap-2">
            <button type="submit" class="btn btn-primary btn-sm">Filtrer</button>
            <a href="index.php?action=auditLogs" class="btn btn-outline-secondary btn-sm">Réinitialiser</a>
        </div>
    </form>
</div>

<div class="ops-card overflow-hidden mb-4">
    <div class="table-responsive">
        <table class="table table-hover ops-table mb-0">
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Date / Heure</th>
                    <th>Acteur</th>
                    <th>Action</th>
                    <th>Cible</th>
                    <th>Résultat</th>
                    <th>Adresse IP</th>
                </tr>
            </thead>
            <tbody>
            <?php if ($logs === []): ?>
                <tr><td colspan="7" class="text-center text-secondary py-4">Aucun événement trouvé pour ces critères.</td></tr>
            <?php else: ?>
                <?php foreach ($logs as $row): ?>
                    <?php $isFail = ($row['resultat'] ?? '') === 'ECHEC'; ?>
                    <tr class="<?= $isFail ? 'table-danger' : '' ?>">
                        <td class="ops-mono text-secondary"><?= (int) $row['id'] ?></td>
                        <td class="ops-mono text-nowrap"><?= $h($row['created_at'] ?? '') ?></td>
                        <td><?= $h($row['acteur_login'] ?? ($row['user_id'] !== null ? 'ID #' . $row['user_id'] : 'Non authentifié')) ?></td>
                        <td><code class="ops-mono"><?= $h($row['action'] ?? '') ?></code></td>
                        <td><code class="ops-mono text-break"><?= $h($row['cible'] ?? '-') ?></code></td>
                        <td>
                            <span class="badge <?= $isFail ? 'text-bg-danger' : 'text-bg-success' ?>">
                                <?= $h($row['resultat'] ?? '') ?>
                            </span>
                        </td>
                        <td class="ops-mono"><?= $h($row['ip'] ?? '') ?></td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<nav aria-label="Pagination du journal d'audit">
    <ul class="pagination pagination-sm justify-content-center">
        <li class="page-item <?= $page <= 1 ? 'disabled' : '' ?>">
            <a class="page-link" href="<?= $h($buildPageUrl(1)) ?>">&laquo; Première</a>
        </li>
        <li class="page-item <?= $page <= 1 ? 'disabled' : '' ?>">
            <a class="page-link" href="<?= $h($buildPageUrl(max(1, $page - 1))) ?>">&lsaquo; Précédente</a>
        </li>
        <li class="page-item disabled">
            <span class="page-link">Page <?= $page ?> sur <?= $totalPages ?></span>
        </li>
        <li class="page-item <?= $page >= $totalPages ? 'disabled' : '' ?>">
            <a class="page-link" href="<?= $h($buildPageUrl(min($totalPages, $page + 1))) ?>">Suivante &rsaquo;</a>
        </li>
        <li class="page-item <?= $page >= $totalPages ? 'disabled' : '' ?>">
            <a class="page-link" href="<?= $h($buildPageUrl($totalPages)) ?>">Dernière &raquo;</a>
        </li>
    </ul>
</nav>

<?php require __DIR__ . '/../views/partials/footer.php'; ?>
