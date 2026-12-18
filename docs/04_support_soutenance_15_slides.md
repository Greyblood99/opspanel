# Support de soutenance — OpsPanel (15 diapositives · 15 minutes)

> **Règles de mise en page (Section 4.3) :**
> - **Mots-clés uniquement** (jamais de paragraphes sur les diapositives).
> - **Extraits de code en police fixe et en grand** (`Consolas` / `JetBrains Mono`, taille >= 16-18 pt).
> - **Aucun mot de passe réel** à l'écran.
> - **1 minute par diapositive** en moyenne ; les « Notes orateur » servent uniquement à ton discours oral.

---

## Slide 1 — Contexte : déléguer sans donner `root`
**À l'écran :**
- **EXPERTY** : cabinet comptable (80 collaborateurs, équipe IT de 6 dont 3 alternants)
- **Serveur `SRV-OPS01`** : Linux sans IHM, héberge paie historique (Delphi)
- **Problème** : gestes quotidiens bloqués par mot de passe `root` unique
- **Objectif OpsPanel** : déléguer les gestes courants, **pas les pleins pouvoirs**, avec traçabilité

*Note orateur :* Présente le constat terrain : le responsable perd son temps sur des gestes simples car `root` est vital pour la paie. OpsPanel délègue sous contrôle.

---

## Slide 2 — Les 3 rôles, la matrice des droits et le hors-périmètre
**À l'écran :**

| Rôle | Droits clés |
| :--- | :--- |
| **Utilisateur (`1`)** | Son dossier (F4), son mot de passe |
| **Alternant (`2`)** | Création comptes, reset MDP, groupe secondaire, tableau de bord, F4, F5 |
| **Administrateur (`3`)** | Tout + création groupe, liste comptes, audit + **Mode admin (`300 s`)** pour suppression, groupe principal, `kill` |

- **Hors-périmètre** : 1 seul serveur (`SRV-OPS01`), pas d'annuaire, **application de paie & base exclues**

*Note orateur :* Insiste sur le fait que le mode administrateur est réservé au rôle 3 uniquement et retombe automatiquement au bout de 5 minutes.

---

## Slide 3 — Architecture : `public/` seul servi, contrôleur frontal et table de routes
**À l'écran :**
- **Apache** : `DocumentRoot /var/www/opspanel/public` (`app/`, `config/`, `sql/` inaccessibles en HTTP)
- **Contrôleur frontal unique** : `public/index.php`
- **Séparation** : traitement en haut, affichage échappé en bas

```php
$routes = [
    'login'      => ['file' => 'login.php',      'min' => null],
    'files'      => ['file' => 'files.php',      'min' => 1],
    'dashboard'  => ['file' => 'dashboard.php',  'min' => 2],
    'deleteUser' => ['file' => 'deleteUser.php', 'min' => 3],
];
Auth::requireRole($routes[$action]['min']);
```

*Note orateur :* Aucun chemin de fichier n'est construit depuis l'URL : toute action absente du tableau renvoie `404` et est journalisée.

---

## Slide 4 — Modèle de données et compte BDD à droits limités
**À l'écran :**
- **3 tables MariaDB** (distinctes de `/etc/passwd`) :
  - `roles` (`id`, `nom`)
  - `users` (`id`, `login`, `password_hash`, `role_id` FK)
  - `audit_logs` (`id`, `user_id` NULL, `action`, `cible`, `resultat`, `ip`, `created_at`)
- **Compte applicatif dédié `'opspanel'@'localhost'`** :

```sql
GRANT SELECT, INSERT, UPDATE ON opspanel.users      TO 'opspanel'@'localhost';
GRANT SELECT                 ON opspanel.roles      TO 'opspanel'@'localhost';
GRANT SELECT, INSERT         ON opspanel.audit_logs TO 'opspanel'@'localhost';
```

*Note orateur :* Pas de `DELETE`, `DROP` ni `ALTER` pour l'application web : même compromise, elle ne peut ni modifier le schéma ni effacer les logs en base.

---

## Slide 5 — Authentification, session, rôles et jeton CSRF
**À l'écran :**
- **Mots de passe** : `password_hash()` / `password_verify()`, erreur login identique
- **Session durcie** : `session_regenerate_id(true)`, `httponly`, `samesite=Strict`, `use_strict_mode=1`
- **Contrôle d'accès unique** : `Auth::requireRole($min)` + `Auth::requireAdminMode()`
- **Anti-falsification (CSRF)** : `bin2hex(random_bytes(32))` + `hash_equals()` sur chaque `POST`

```php
if (!is_string($token) || !hash_equals($_SESSION['csrf_login'], $token)) {
    http_response_code(403); exit('Jeton CSRF invalide.');
}
```

*Note orateur :* Masquer un lien dans le menu n'est jamais une sécurité : chaque route vérifie le rôle côté serveur et journalise les accès refusés.

---

## Slide 6 — L'injection de commande démontrée sur code naïf *(diapo pivot)*
**À l'écran :**
```php
// Code naïf vulnérable testé sur SRV-OPS01
$output = shell_exec('id ' . $_GET['login']);
```
- **Entrée testée** : `jeremie; whoami; cat /etc/hostname`
- **Effet** : exécution arbitraire sous `www-data` + lecture de fichiers système
- **[INSÉRER CAPTURE D'ÉCRAN DE L'EXPLOITATION SUR `demo_naif.php`]**

*Note orateur :* C'est la vulnérabilité centrale du sujet : dès qu'une app web concatène une saisie utilisateur dans un shell, le serveur est compromis. Tout le reste de l'architecture répond à ce risque.

---

## Slide 7 — Les parades : échappement, liste blanche, aucune commande libre
**À l'écran :**
- **Liste blanche regex stricte** : `/\A[a-z][a-z0-9_-]{2,31}\z/` + `/etc/opspanel/groups.allowed`
- **Aucun shell intermédiaire** : `proc_open()` avec tableau d'arguments
- **Revalidation côté Bash** dans chaque script `/opt/opspanel/*.sh`
- **HTML / SQL** : `htmlspecialchars(..., ENT_QUOTES, 'UTF-8')` + requêtes préparées PDO

```php
$cmd = array_merge(['/usr/bin/sudo', '-n', self::ACTIONS[$action]], $args);
$proc = proc_open($cmd, [0 => ['pipe','r'], 1 => ['pipe','w'], 2 => ['pipe','w']], $pipes);
```

*Note orateur :* Même saisie dans OpsPanel → rejet immédiat avant toute exécution, et tentative tracée dans le journal d'audit.

---

## Slide 8 — Séparation des privilèges (schéma) et solutions écartées
**À l'écran :**
- **Chaîne de privilèges** :
  `Navigateur` → `Apache (www-data)` → `sudo -n (liste blanche)` → `Scripts /opt/opspanel/*.sh (root:root, 0750)` → `Commande système / runuser`
- **Solutions écartées** :
  - Apache en `root` ❌
  - `www-data ALL=(ALL) NOPASSWD: ALL` ❌
  - `shell_exec()` / mots de passe en arguments CLI ❌
  - F4 / F5 exécutés en `root` ou `www-data` ❌

*Note orateur :* Chaque couche a le minimum strict de droits ; `sudo -l` en `www-data` n'autorise que les 10 scripts nommés.

---

## Slide 9 — Gestion des comptes (F2) et mot de passe par `stdin`
**À l'écran :**
- **Actions encadrées** : `create_user`, `reset_password`, `delete_user`, `create_group`, `add_to_group`, `set_primary_group`
- **Protections** : refus `UID/GID < 1000` et comptes protégés (`root`, `www-data`, `paie`, `opspanel`)
- **Mot de passe via `stdin` (RG04)** : invisible dans `ps aux`

```bash
IFS= read -r PASSWORD
printf '%s:%s\n' "$LOGIN" "$PASSWORD" | chpasswd
```

*Note orateur :* Passer le mot de passe en argument le rendrait visible dans la liste des processus Linux : `stdin` garantit qu'il ne fuite jamais.

---

## Slide 10 — Tableau de bord et arrêt encadré d'un processus (F3)
**À l'écran :**
- **Sources noyau en priorité** : `/proc/loadavg`, `/proc/uptime`, `/proc/meminfo` (`MemAvailable`)
- **Commandes format stable** : `df -PT`, `who`, `ps -eo ... --sort=-%mem`
- **Alertes & refresh** : seuil `> 80 %` en rouge, actualisation auto `15 s`
- **Arrêt de processus (`kill_process.sh`)** :
  - Mode admin + PID numérique `> 1` + confirmation avec nom
  - Refus `UID < 1000` et services protégés (`paie`, `mariadbd`, `apache2`, `sshd`, `systemd`)
  - `SIGTERM` puis `SIGKILL`

*Note orateur :* On lit `MemAvailable` et non `MemFree` pour refléter la mémoire réellement utilisable ; l'application de paie et MariaDB sont protégées à deux niveaux (PHP + script).

---

## Slide 11 — Gestionnaire de fichiers (F4) et traversée de répertoire
**À l'écran :**
- **Auth Linux réelle (`auth_linux.sh`)** : PAM via `nobody` + `su` (pty), mot de passe par `stdin`
- **Identité d'exécution** : `runuser -u "$LOGIN"` → **le noyau décide** (RG03)
- **Anti-traversée (`fs_worker.py`)** : `os.path.realpath()` + `os.path.commonpath()` (bloque `..`, absolu, **liens symboliques**)
- **Écritures** : UTF-8 `<= 512 Kio`, atomique (`mkstemp` + `fsync` + `os.replace`), suppression récursive en mode admin

```python
real_target = os.path.realpath(candidate)
if os.path.commonpath([real_base, real_target]) != real_base:
    raise PermissionError("Hors périmètre autorisé")
```

*Note orateur :* Même en mode administrateur, le gestionnaire de fichiers n'élève jamais les droits Linux : si le noyau refuse, OpsPanel renvoie le refus.

---

## Slide 12 — Invite de commande (F5) : qui exécute et ce qui l'encadre
**À l'écran :**
- **Exécution sans privilèges** : `exec_user.sh` → `runuser -u "$LOGIN"` → `bash --noprofile --norc`
- **Commande par `stdin`** : absente de `ps`
- **Garde-fous** : non interactif, `cwd` en session, timeout `10 s`, sortie max `32 Kio`
- **Anti-secret dans le journal** : avertissement UI + masquage regex avant `Audit::log()`

*Note orateur :* Le filtrage regex masque `password=`, `--password`, `mysql -p`, `echo ... | chpasswd` avant écriture en base et dans `syslog`.

---

## Slide 13 — Journal d'audit (F6) et double écriture
**À l'écran :**
- **Fonction unique** : `Audit::log($userId, $action, $resultat, $cible)`
- **Double destination (RG07)** :
  1. MariaDB `audit_logs` (consultation filtrée/paginée par l'admin)
  2. `syslog` / `journald` (`openlog('opspanel', ...)` — **non modifiable par `www-data`**)
- **Événements tracés** : connexions/échecs, refus de rôle/CSRF, gestes F2/F3/F4/F5, traversées — **jamais de mot de passe**

*Note orateur :* Si un attaquant compromet l'application web, il ne peut pas effacer `journald` géré par `root`.

---

## Slide 14 — Difficultés rencontrées (les vraies)
**À l'écran :**
- **Systemd sur Ubuntu (`apache2.service`)** : `ProtectProc=invisible` + `ProcSubset=pid` bloquaient `/proc` et `ps` → résolu par drop-in systemd
- **Compatibilité `sudo-rs`** : rejet de `Defaults:www-data !requiretty` dans `sudoers`
- **Vérification PAM depuis `root` (`auth_linux.sh`)** : `pam_rootok` court-circuitait `su` → contourné par `runuser -u nobody`
- **Séparation `systemd` / `ps` / liens symboliques** : résolution réelle via `os.path.realpath()` côté compte utilisateur

*Note orateur :* Insiste sur le fait que ce sont des vrais comportements système découverts lors des tests sur `SRV-OPS01` et résolus proprement.

---

## Slide 15 — Bilan et risques résiduels signalés au responsable
**À l'écran :**
- **Ce qui fonctionne** : F1 à F6 complets, séparation des privilèges validée, réinstallation documentée
- **Risques résiduels signalés au responsable informatique** :
  - **Transport HTTP** sur réseau local → activer **HTTPS** (TLS) pour chiffrer mots de passe et cookies (`secure=true`)
  - **Force brute** sur `login` / `auth_linux` → ajouter temporisation / blocage (`Fail2ban` ou compteur d'échecs)
  - **Application de paie** : veiller à maintenir `paie` et ses services dans `/etc/opspanel/protected_services` et `protected_users`

*Note orateur :* Termine en posture professionnelle : aucun outil n'est parfait, on remonte clairement les limites connues et les mesures de durcissement suivantes au responsable.
