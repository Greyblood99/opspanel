# Documentation technique — Projet OpsPanel (3.2 SLAM)

**Environnement cible :** Ubuntu Server / Debian (VM `SRV-OPS01` sous VMware Workstation)  
**Pile technique :** Apache 2, PHP 8+, MariaDB, Python 3, `sudo`, Bash  

---

## 1. Arborescence du projet

```text
/var/www/opspanel/
├── public/                        # Seul dossier servi par Apache (DocumentRoot)
│   └── index.php                  # Contrôleur frontal unique et table de routes
├── app/
│   ├── controllers/               # Traitement métier + rendu HTML échappé
│   │   ├── login.php
│   │   ├── logout.php
│   │   ├── admin.php
│   │   ├── adminMode.php
│   │   ├── dashboard.php
│   │   ├── killProcess.php
│   │   ├── createUser.php
│   │   ├── deleteUser.php
│   │   ├── resetPassword.php
│   │   ├── createGroup.php
│   │   ├── addToGroup.php
│   │   ├── setPrimaryGroup.php
│   │   ├── users.php
│   │   ├── files.php
│   │   ├── terminal.php
│   │   ├── changePassword.php
│   │   └── auditLogs.php
│   ├── models/
│   │   └── User.php
│   ├── services/
│   │   ├── Audit.php              # Double journalisation syslog + MariaDB
│   │   ├── Auth.php               # Contrôle de rôle + mode administrateur
│   │   ├── Groups.php             # Lecture de /etc/opspanel/groups.allowed
│   │   ├── LinuxSession.php       # Infos /etc/passwd (UID >= 1000) + auth PAM
│   │   └── Privileged.php         # Exécution proc_open via sudo sans shell
│   └── views/
│       └── login.php
├── config/
│   ├── database.example.php       # Modèle versionné sans mot de passe
│   └── database.php               # Configuration locale (ignorée par Git)
├── sql/
│   ├── schema.sql                 # Structure des tables (roles, users, audit_logs)
│   ├── roles.sql                  # Jeu minimal des 3 rôles
│   └── droits.sql                 # Compte MariaDB limité opspanel@localhost
└── deploy/
    ├── install.sh                 # Script d'installation système
    ├── apache/opspanel.conf       # VirtualHost Apache (public/ uniquement)
    ├── systemd/apache2-opspanel.conf  # Override systemd pour lecture /proc
    ├── sudoers/opspanel           # Règles sudo nominatives pour www-data
    ├── etc-opspanel/              # Listes blanches et protections initiales
    └── opt-opspanel/              # Scripts Bash (root:root) et workers Python

/opt/opspanel/                     # Emplacement système des scripts (root:root)
/etc/opspanel/                     # Registres de configuration (root:root, 0644)
/etc/sudoers.d/opspanel            # Règles sudoers actives (root:root, 0440)
```

---

## 2. Schéma de la base de données (`opspanel`)

### 2.1 Tables (`sql/schema.sql` et `sql/roles.sql`)
- **`roles`** : `id INT AUTO_INCREMENT PK`, `nom VARCHAR(50) UNIQUE NOT NULL`
  - Valeurs initiales : `(1, 'UTILISATEUR')`, `(2, 'ALTERNANT')`, `(3, 'ADMIN')`.
- **`users`** : `id INT AUTO_INCREMENT PK`, `login VARCHAR(50) UNIQUE NOT NULL`, `password_hash VARCHAR(255) NOT NULL`, `role_id INT NOT NULL` (FK → `roles.id`), `created_at TIMESTAMP`.
- **`audit_logs`** : `id INT AUTO_INCREMENT PK`, `user_id INT NULL`, `action VARCHAR(255)`, `cible VARCHAR(255)`, `resultat VARCHAR(50)`, `ip VARCHAR(50)`, `created_at TIMESTAMP`.

### 2.2 Droits du compte applicatif (`sql/droits.sql`)
Le compte `'opspanel'@'localhost'` ne possède aucun droit DDL (`DROP`, `ALTER`, `CREATE`) ni `DELETE` :

```sql
CREATE USER 'opspanel'@'localhost' IDENTIFIED BY 'CHANGER_MOI';
GRANT SELECT, INSERT, UPDATE ON opspanel.users TO 'opspanel'@'localhost';
GRANT SELECT ON opspanel.roles TO 'opspanel'@'localhost';
GRANT SELECT, INSERT ON opspanel.audit_logs TO 'opspanel'@'localhost';
FLUSH PRIVILEGES;
```

---

## 3. Table des routes (`public/index.php`)

Toutes les requêtes passent par `public/index.php?action=<route>`. Toute route absente du tableau `$routes` renvoie `404` et journalise `ROUTE_INCONNUE`.

| Route | Contrôleur | Rôle minimal (`min`) | Condition supplémentaire |
| :--- | :--- | :---: | :--- |
| `login` | `app/controllers/login.php` | `null` (public) | CSRF POST |
| `logout` | `app/controllers/logout.php` | `1` | — |
| `files` | `app/controllers/files.php` | `1` | Authentification Linux réelle (`auth_linux`) ; suppression récursive en mode admin uniquement |
| `changePassword` | `app/controllers/changePassword.php` | `1` | Vérification mot de passe actuel ; limité à l'utilisateur connecté |
| `dashboard` | `app/controllers/dashboard.php` | `2` | — |
| `createUser` | `app/controllers/createUser.php` | `2` | Groupe présent dans `/etc/opspanel/groups.allowed` |
| `addToGroup` | `app/controllers/addToGroup.php` | `2` | Groupe présent dans `/etc/opspanel/groups.allowed` |
| `resetPassword` | `app/controllers/resetPassword.php` | `2` | Compte non système (`UID >= 1000`) |
| `terminal` | `app/controllers/terminal.php` | `2` | Authentification Linux réelle ; aucune élévation |
| `admin` | `app/controllers/admin.php` | `3` | — |
| `users` | `app/controllers/users.php` | `3` | Lecture seule de `/etc/passwd` |
| `createGroup` | `app/controllers/createGroup.php` | `3` | — |
| `adminMode` | `app/controllers/adminMode.php` | `3` | Ré-authentification ; dure `300 s` |
| `auditLogs` | `app/controllers/auditLogs.php` | `3` | Requêtes préparées + pagination |
| `setPrimaryGroup` | `app/controllers/setPrimaryGroup.php` | `3` | `Auth::requireAdminMode()` |
| `deleteUser` | `app/controllers/deleteUser.php` | `3` | `Auth::requireAdminMode()` + ressaisie login |
| `killProcess` | `app/controllers/killProcess.php` | `3` | `Auth::requireAdminMode()` + confirmation + services protégés |

---

## 4. Scripts privilégiés (`/opt/opspanel/`)

Tous les scripts `.sh` sont possédés par `root:root` en mode `0750` (non modifiables par `www-data`). Le fichier `_common.sh` (`0644`) centralise la validation regex (`^[a-z][a-z0-9_-]{2,31}$`), les comptes protégés et les registres `/etc/opspanel/`. Les workers Python (`0755`) s'exécutent uniquement après abandon de privilèges via `runuser -u "$LOGIN"`.

| Script | Paramètres CLI | Entrée standard (`stdin`) | Codes de retour |
| :--- | :--- | :--- | :--- |
| `create_user.sh` | `<login> <groupe>` | `<mot_de_passe>\n` | `0`: OK (`stdout: OK`), `2`: login/args invalides, `3`: existe déjà, `4`: mot de passe invalide, `5`: groupe non autorisé / GID `< 1000`, `7`: utilisateur protégé, `9`: échec vérification |
| `reset_password.sh` | `<login>` | `<mot_de_passe>\n` | `0`: OK, `2`: login invalide, `3`: introuvable, `4`: politique MDP, `7`: UID `< 1000`, `8`: protégé |
| `delete_user.sh` | `<login>` | — | `0`: OK, `2`: login invalide, `3`: introuvable, `7`: UID `< 1000`, `8`: protégé, `9`: échec `userdel -r` |
| `create_group.sh` | `<groupe>` | — | `0`: OK, `2`: nom invalide, `3`: existe déjà, `6`: erreur écriture `groups.allowed`, `7`: GID `< 1000` |
| `add_to_group.sh` | `<login> <groupe>` | — | `0`: OK, `2`: login invalide, `3`: user introuvable, `4`: groupe introuvable, `5`: groupe refusé, `7`: UID `< 1000`, `8`: protégé, `9`: échec vérif, `10`: déjà membre |
| `set_primary_group.sh` | `<login> <groupe>` | — | `0`: OK, `2`: format invalide, `3`: user introuvable, `4`: groupe introuvable, `7`: compte/groupe système ou refusé, `9`: échec vérif |
| `kill_process.sh` | `<pid>` | — | `0`: OK, `2`: PID invalide (`<= 1`), `3`: introuvable, `7`: UID `< 1000` ou thread noyau, `8`: service protégé, `9`: échec `SIGTERM`/`SIGKILL` |
| `auth_linux.sh` | `<login>` | `<mot_de_passe>\n` | `0`: OK, `1`: mot de passe incorrect, `2`: login invalide, `3`: introuvable, `4`: MDP vide, `7`: UID `< 1000` |
| `fs_action.sh` (+ `fs_worker.py`) | `<login> <op> <base_dir> [args...]` | Contenu texte (si `op=write`) | Wrapper: `2`/`3`/`7` ; Worker: `0` (`{"ok":true,...}`), `1` (`{"ok":false,"error":...,"code":...}`) |
| `exec_user.sh` (+ `exec_worker.py`) | `<login> <cwd>` | `<commande>\n` | Wrapper: `2`/`3`/`7` ; Worker: `0` (JSON `{code,stdout,stderr,cwd,truncated}`), `7` (refus si `root`) |

---

## 5. Configuration `sudo` et durcissements système

### 5.1 Fichier `/etc/sudoers.d/opspanel` (`root:root`, mode `0440`)
```text
www-data ALL=(root) NOPASSWD: /opt/opspanel/create_user.sh
www-data ALL=(root) NOPASSWD: /opt/opspanel/reset_password.sh
www-data ALL=(root) NOPASSWD: /opt/opspanel/delete_user.sh
www-data ALL=(root) NOPASSWD: /opt/opspanel/create_group.sh
www-data ALL=(root) NOPASSWD: /opt/opspanel/add_to_group.sh
www-data ALL=(root) NOPASSWD: /opt/opspanel/set_primary_group.sh
www-data ALL=(root) NOPASSWD: /opt/opspanel/kill_process.sh
www-data ALL=(root) NOPASSWD: /opt/opspanel/auth_linux.sh
www-data ALL=(root) NOPASSWD: /opt/opspanel/fs_action.sh
www-data ALL=(root) NOPASSWD: /opt/opspanel/exec_user.sh
```

### 5.2 Override systemd Apache (`/etc/systemd/system/apache2.service.d/opspanel.conf`)
Sur Ubuntu Server récent, le service `apache2` active par défaut `ProtectProc=invisible` et `ProcSubset=pid`, ce qui masque `/proc/loadavg`, `/proc/uptime`, `/proc/meminfo` et les autres processus à `ps`. Cet override rétablit la visibilité nécessaire au tableau de bord (F3) :

```ini
[Service]
ProtectProc=default
ProcSubset=all
```

---

## 6. Procédure d'installation complète (depuis une VM vierge)

### Étape 1 — Prérequis paquets (en `root`)
```bash
apt update
apt install -y apache2 mariadb-server php libapache2-mod-php php-mysql python3 git sudo
```

### Étape 2 — Déploiement du code source
```bash
git clone <URL_DEPOT_PRIVE> /var/www/opspanel
chown -R root:www-data /var/www/opspanel
chmod -R 750 /var/www/opspanel
```

### Étape 3 — Base de données MariaDB
```bash
mariadb -e "CREATE DATABASE opspanel CHARACTER SET utf8mb4;"
mariadb opspanel < /var/www/opspanel/sql/schema.sql
mariadb opspanel < /var/www/opspanel/sql/roles.sql
```

Adapter le mot de passe dans `sql/droits.sql` (ne jamais utiliser de mot de passe trivial en production) puis exécuter :
```bash
mariadb < /var/www/opspanel/sql/droits.sql
```

Créer le premier compte administrateur OpsPanel (remplacer `<MOT_DE_PASSE_ADMIN>` lors de la saisie) :
```bash
HASH=$(php -r 'echo password_hash("CHANGER_MOI", PASSWORD_DEFAULT);')
mariadb opspanel -e "INSERT INTO users (login, password_hash, role_id) VALUES ('admin', '$HASH', 3);"
```

Configurer `config/database.php` à partir du modèle (lisible par `www-data`, non modifiable) :
```bash
cp /var/www/opspanel/config/database.example.php /var/www/opspanel/config/database.php
# Renseigner le mot de passe du compte MariaDB opspanel dans config/database.php
chown root:www-data /var/www/opspanel/config/database.php
chmod 0640 /var/www/opspanel/config/database.php
```

### Étape 4 — Scripts privilégiés, `sudoers` et override systemd
```bash
cd /var/www/opspanel
bash deploy/install.sh
```
*(Crée `/opt/opspanel/*.sh` en `0750` `root:root`, les workers Python en `0755`, `/etc/opspanel/*`, `/etc/sudoers.d/opspanel` en `0440` vérifié par `visudo -cf`, et `/etc/systemd/system/apache2.service.d/opspanel.conf`.)*

### Étape 5 — VirtualHost Apache (`public/` uniquement)
```bash
cp /var/www/opspanel/deploy/apache/opspanel.conf /etc/apache2/sites-available/opspanel.conf
a2dissite 000-default.conf
a2ensite opspanel.conf
systemctl reload apache2
```

### Étape 6 — Vérifications post-installation
```bash
sudo -u www-data sudo -l
sudo -u www-data sudo -n id   # Doit être refusé
find /var/www/opspanel/app /var/www/opspanel/public -name "*.php" -exec php -l {} +
python3 -m py_compile /opt/opspanel/exec_worker.py /opt/opspanel/fs_worker.py
```
