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
?>

<p><a href="index.php?action=admin">Retour à l'administration</a> | <a href="index.php?action=dashboard">Tableau de bord</a></p>

<h1>Journal d'audit OpsPanel</h1>
<p>Total : <strong><?= $totalLignes ?></strong> événement(s) — Page <?= $page ?> / <?= $totalPages ?> (tri : date décroissante).</p>

<form method="GET" action="index.php">
    <input type="hidden" name="action" value="auditLogs">

    <label>Période rapide :
        <select name="periode">
            <?php foreach ($periodesAutorisees as $k => $label): ?>
                <option value="<?= $h($k) ?>" <?= $periode === $k ? 'selected' : '' ?>>
                    <?= $h($label) ?>
                </option>
            <?php endforeach; ?>
        </select>
    </label>

    <label>Du :
        <input type="date" name="date_debut" value="<?= $h($dateDebut) ?>">
    </label>

    <label>Au :
        <input type="date" name="date_fin" value="<?= $h($dateFin) ?>">
    </label>

    <br><br>

    <label>Acteur :
        <select name="acteur">
            <option value="">Tous les acteurs</option>
            <option value="__none__" <?= $acteur === '__none__' ? 'selected' : '' ?>>Non authentifié / système</option>
            <?php foreach ($acteursDisponibles as $act): ?>
                <option value="<?= $h($act) ?>" <?= $acteur === $act ? 'selected' : '' ?>>
                    <?= $h($act) ?>
                </option>
            <?php endforeach; ?>
        </select>
    </label>

    <label>Type d'action :
        <select name="type_action">
            <option value="">Toutes les actions</option>
            <?php foreach ($actionsDisponibles as $actName): ?>
                <option value="<?= $h($actName) ?>" <?= $typeAct === $actName ? 'selected' : '' ?>>
                    <?= $h($actName) ?>
                </option>
            <?php endforeach; ?>
        </select>
    </label>

    <label>Résultat :
        <select name="resultat">
            <option value="">Tous</option>
            <option value="SUCCES" <?= $resultat === 'SUCCES' ? 'selected' : '' ?>>SUCCES</option>
            <option value="ECHEC" <?= $resultat === 'ECHEC' ? 'selected' : '' ?>>ECHEC</option>
        </select>
    </label>

    <button type="submit">Filtrer</button>
    <a href="index.php?action=auditLogs">Réinitialiser</a>
</form>

<br>

<table border="1" cellpadding="6" cellspacing="0">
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
        <tr><td colspan="7">Aucun événement trouvé pour ces critères.</td></tr>
    <?php else: ?>
        <?php foreach ($logs as $row): ?>
            <?php $isFail = ($row['resultat'] ?? '') === 'ECHEC'; ?>
            <tr style="<?= $isFail ? 'background:#ffe6e6;' : '' ?>">
                <td><?= (int) $row['id'] ?></td>
                <td><?= $h($row['created_at'] ?? '') ?></td>
                <td><?= $h($row['acteur_login'] ?? ($row['user_id'] !== null ? 'ID #' . $row['user_id'] : 'Non authentifié')) ?></td>
                <td><code><?= $h($row['action'] ?? '') ?></code></td>
                <td><code><?= $h($row['cible'] ?? '-') ?></code></td>
                <td style="<?= $isFail ? 'color:#b00020;font-weight:bold;' : 'color:#1b5e20;font-weight:bold;' ?>">
                    <?= $h($row['resultat'] ?? '') ?>
                </td>
                <td><?= $h($row['ip'] ?? '') ?></td>
            </tr>
        <?php endforeach; ?>
    <?php endif; ?>
    </tbody>
</table>

<p>
    <?php if ($page > 1): ?>
        <a href="<?= $h($buildPageUrl(1)) ?>">&laquo; Première</a> |
        <a href="<?= $h($buildPageUrl($page - 1)) ?>">&lsaquo; Précédente</a> |
    <?php endif; ?>

    Page <?= $page ?> sur <?= $totalPages ?>

    <?php if ($page < $totalPages): ?>
        | <a href="<?= $h($buildPageUrl($page + 1)) ?>">Suivante &rsaquo;</a>
        | <a href="<?= $h($buildPageUrl($totalPages)) ?>">Dernière &raquo;</a>
    <?php endif; ?>
</p>
