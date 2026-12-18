# Dossier de conception — Projet OpsPanel (3.2 SLAM)

**Contexte :** Service informatique d'EXPERTY — Administration déléguée du serveur Linux `SRV-OPS01`  
**Auteur :** Jérémie Charrault  
**Version :** 1.0  

---

## 1. Contexte, objectifs et périmètre

### 1.1 Le besoin métier
Le cabinet d'expertise comptable **EXPERTY** héberge sur un serveur Linux sans interface graphique (`SRV-OPS01`) la partie serveur d'une application de paie historique développée en Delphi. Jusqu'ici, seul le responsable informatique disposait du mot de passe `root` pour effectuer les gestes d'administration courants (création de comptes, réinitialisation de mots de passe, gestion de groupes, intervention sur les fichiers, surveillance du disque et des processus).

**OpsPanel** est l'interface web d'administration qui permet de **déléguer ces gestes sans jamais communiquer le mot de passe `root`**, tout en conservant la traçabilité complète des actions effectuées.

### 1.2 Périmètre et hors-périmètre
- **Dans le périmètre :** administration locale du seul serveur `SRV-OPS01` sur lequel OpsPanel est installé (comptes Linux humains `UID >= 1000`, groupes autorisés, tableau de bord système, gestionnaire de fichiers et invite de commande sous identité Linux, journal d'audit).
- **Hors périmètre :** aucune gestion de parc ni machine distante, aucun remplacement d'annuaire d'entreprise, aucune élévation `root` pour le serveur web, et **exclusion explicite** de l'application de paie (fichiers, base de données et processus protégés contre toute modification ou arrêt).

---

## 2. Les rôles et la matrice complète des droits

OpsPanel distingue trois populations définies dans la table `roles` :
1. **Utilisateur (`role_id = 1`)** : consulte et gère uniquement son propre dossier personnel (F4) et modifie son propre mot de passe.
2. **Alternant (`role_id = 2`)** : effectue les gestes délégués courants (création de compte Linux, réinitialisation de mot de passe, ajout à un groupe secondaire), consulte le tableau de bord système (F3), utilise le gestionnaire de fichiers (F4) et l'invite de commande sous son propre compte Linux (F5).
3. **Administrateur (`role_id = 3`)** : possède l'ensemble des droits précédents ainsi que les actions d'administration avancées (liste des comptes, création de groupes, consultation du journal d'audit). Les opérations les plus sensibles nécessitent en plus l'activation du **mode administrateur temporaire** (ré-authentification valide `300` secondes).

### Matrice des rôles et des droits par route (`public/index.php`)

| Route (`?action=...`) | Fonctionnalité | Utilisateur (`1`) | Alternant (`2`) | Administrateur (`3`) | Mode admin requis |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `login` | Authentification OpsPanel (F1) | Public | Public | Public | Non |
| `logout` | Déconnexion et destruction de session (F1) | Oui | Oui | Oui | Non |
| `files` | Gestionnaire de fichiers sous identité Linux (F4) | Son dossier uniquement | Oui (tiers journalisé) | Oui (tiers journalisé) | Pour suppression récursive uniquement |
| `changePassword` | Changement de son propre mot de passe | Oui | Oui | Oui | Non |
| `dashboard` | Tableau de bord système + rafraîchissement (F3) | Non (`403`) | Oui | Oui | Non |
| `createUser` | Créer un compte Linux avec groupe autorisé (F2) | Non (`403`) | Oui | Oui | Non |
| `addToGroup` | Ajouter un compte à un groupe secondaire (F2) | Non (`403`) | Oui | Oui | Non |
| `resetPassword` | Réinitialiser un mot de passe Linux par `stdin` (F2) | Non (`403`) | Oui | Oui | Non |
| `terminal` | Invite de commande sans privilèges (F5) | Non (`403`) | Oui | Oui | Non |
| `admin` | Espace d'administration (F1) | Non (`403`) | Non (`403`) | Oui | Non |
| `users` | Liste des comptes `/etc/passwd` (F2) | Non (`403`) | Non (`403`) | Oui | Non |
| `createGroup` | Créer un groupe Linux et l'inscrire dans `groups.allowed` (F2) | Non (`403`) | Non (`403`) | Oui | Non |
| `adminMode` | Activer le mode administrateur par ré-authentification (F1) | Non (`403`) | Non (`403`) | Oui | — |
| `auditLogs` | Consultation filtrée et paginée du journal d'audit (F6) | Non (`403`) | Non (`403`) | Oui | Non |
| `setPrimaryGroup` | Changer le groupe principal d'un compte Linux (F2) | Non (`403`) | Non (`403`) | Oui | **Oui** |
| `deleteUser` | Supprimer un compte Linux non système (F2) | Non (`403`) | Non (`403`) | Oui | **Oui** |
| `killProcess` | Arrêter un processus non système / non protégé (F3) | Non (`403`) | Non (`403`) | Oui | **Oui** |

---

## 3. Modèle de données justifié

La base MariaDB `opspanel` est strictement distincte du système Linux : elle ne stocke ni comptes système, ni mots de passe en clair (RG04), ni données de l'application de paie.

```mermaid
erDiagram
    ROLES ||--o{ USERS : "attribue"
    USERS ||--o{ AUDIT_LOGS : "genere"

    ROLES {
        int id PK
        varchar nom UK "UTILISATEUR, ALTERNANT, ADMIN"
    }
    USERS {
        int id PK
        varchar login UK
        varchar password_hash "Empreinte password_hash()"
        int role_id FK
        timestamp created_at
    }
    AUDIT_LOGS {
        int id PK
        int user_id "Nullable si non authentifie"
        varchar action
        varchar cible
        varchar resultat "SUCCES ou ECHEC"
        varchar ip
        timestamp created_at
    }
```

### Justifications des choix de modélisation
- **Table `roles` dédiée** : contrainte de clé étrangère (`users.role_id -> roles.id`) évitant toute chaîne libre incohérente.
- **Empreintes `password_hash`** : aucun mot de passe en clair ni réversible ; vérification via `password_verify()` (`bcrypt`/algorithme par défaut de PHP).
- **Colonne `audit_logs.user_id` nullable** : permet de journaliser les échecs de connexion, jetons CSRF invalides ou routes inconnues avant authentification.
- **Double écriture du journal (RG07)** : chaque appel à `Audit::log()` écrit dans `audit_logs` (pour la consultation filtrée) **et** dans le journal système via `syslog(LOG_INFO, ...)` (`openlog('opspanel', ...)`). L'application web ne dispose d'aucun droit pour modifier ou effacer le journal système.
- **Principe du moindre privilège en base** : l'utilisateur MariaDB dédié `'opspanel'@'localhost'` ne possède que `SELECT, INSERT, UPDATE` sur `users`, `SELECT` sur `roles` et `SELECT, INSERT` sur `audit_logs` (`sql/droits.sql`). Il n'a ni `DELETE`, ni `DROP`, ni `ALTER`.

---

## 4. Architecture du code et séparation des privilèges

### 4.1 Architecture applicative (3.4.1)
- **Seul le dossier `public/` est exposé par Apache** (`DocumentRoot /var/www/opspanel/public`). Les fichiers `app/`, `config/database.php`, `sql/` et `deploy/` sont inaccessibles par HTTP.
- **Contrôleur frontal unique** : `public/index.php` démarre la session (`use_strict_mode=1`, cookie `httponly`, `samesite=Strict`), valide le paramètre `?action=` contre une **table de routes en liste blanche** (`$routes`), puis appelle `Auth::requireRole($routes[$action]['min'])` avant d'inclure le contrôleur cible.
- **Séparation traitement / affichage** : la validation CSRF, les contrôles d'entrée, l'appel aux services (`Privileged`, `LinuxSession`, `Audit`) et la journalisation sont placés en haut des contrôleurs ; le rendu HTML échappé (`htmlspecialchars(..., ENT_QUOTES, 'UTF-8')`) est placé en bas.
- **Requêtes préparées systématiques** : toutes les interactions PDO (`User::findByLogin`, `Audit::log`, `auditLogs.php`, `changePassword.php`) utilisent des requêtes préparées avec liaison de paramètres.

### 4.2 Schéma de la séparation des privilèges

```mermaid
flowchart LR
    Nav["Navigateur client"] -->|"HTTP/HTTPS + Cookie session + Jeton CSRF"| Apache["Apache / PHP (compte www-data)"]
    Apache -->|"proc_open(['/usr/bin/sudo', '-n', script], args, stdin)"| Sudo["sudoers (/etc/sudoers.d/opspanel)"]
    Sudo -->|"Liste blanche nominative uniquement"| Scripts["Scripts Bash (/opt/opspanel/*.sh, root:root, 0750)"]
    Scripts -->|"F2 / F3 : revalidation + stdin"| Sys["Commandes système (useradd, chpasswd, usermod, kill)"]
    Scripts -->|"F4 / F5 : runuser -u <compte>"| UserId["Exécution sans privilège sous l'identité Linux (UID >= 1000)"]
```

### 4.3 Mauvaises solutions écartées
- **Exécuter Apache en `root`** : écarté — une faille applicative (XSS/CSRF/injection/LFI) donnerait instantanément le contrôle complet du serveur et de l'application de paie.
- **Donner `ALL=(ALL) NOPASSWD: ALL` à `www-data`** : écarté — équivaut à donner `root` à l'application web.
- **Appeler `shell_exec()` / `exec()` avec concaténation de chaînes** : écarté — expose aux injections de commande et fait transiter les mots de passe dans la liste des processus (`ps`).
- **Passer les mots de passe en arguments CLI** : écarté (RG04) — visibles dans `/proc/<pid>/cmdline` et `ps aux`. Ils transitent exclusivement par l'entrée standard (`stdin`).
- **Exécuter F4 et F5 sous `www-data` ou `root`** : écarté (RG03) — `fs_action.sh` et `exec_user.sh` abandonnent immédiatement les privilèges via `runuser -u "$LOGIN"` afin que le noyau Linux applique les droits POSIX réels de l'utilisateur.

---

## 5. Démonstration de l'injection de commande et parades (3.4.2)

### 5.1 Code naïf vulnérable (testé hors production sur `SRV-OPS01`)
```php
<?php
// EXEMPLE VOLONTAIREMENT VULNERABLE (NE PAS UTILISER EN PRODUCTION)
$user = $_GET['user'] ?? '';
$output = shell_exec('id ' . $user);
echo '<pre>' . $output . '</pre>';
```

**Exploitation observée :** en passant `user=jeremie; whoami; head -n 3 /etc/passwd`, le shell interprète `;` comme séparateur de commandes et exécute `whoami` puis lit `/etc/passwd` sous l'identité `www-data`.

> **[CAPTURE À INSÉRER : exécution de l'injection de commande sur le code naïf (`test_naif.php`) sur `SRV-OPS01`]**

### 5.2 Parades mises en œuvre dans OpsPanel
1. **Validation stricte par liste blanche** : les identifiants Linux et groupes doivent correspondre à `/\A[a-z][a-z0-9_-]{2,31}\z/` ; les PID à `/\A[1-9][0-9]{0,6}\z/` ; les groupes sont vérifiés dans `/etc/opspanel/groups.allowed`. Tout caractère spécial (`;`, `|`, `&`, `$`, backtick, espace, saut de ligne) est rejeté et journalisé.
2. **Invocation directe sans interpréteur shell** : `Privileged::run()` appelle `proc_open(['/usr/bin/sudo', '-n', $script, ...$args])` avec un **tableau d'arguments** (aucun `/bin/sh -c`).
3. **Passage des secrets et données par `stdin`** : mots de passe (F2/F4), contenu de fichier édité (F4) et commande utilisateur (F5) passent par `stdin`.
4. **Revalidation dans les scripts Bash** : chaque script `/opt/opspanel/*.sh` revalide indépendamment ses paramètres (`_common.sh`) avant d'appeler la commande système.
5. **Restriction `sudo` nominative** : depuis un shell `www-data`, toute commande hors des 10 scripts autorisés est refusée.

> **[CAPTURE À INSÉRER : tentative d'injection dans le champ login/création d'OpsPanel bloquée et ligne correspondante dans `auditLogs`]**  
> **[CAPTURE À INSÉRER : terminal `www-data` montrant `sudo -l` et le refus de `sudo -n id`]**

---

## 6. Jeu de tests et résultats (attaques incluses)

| Catégorie | Scénario testé | Résultat attendu | Statut |
| :--- | :--- | :--- | :---: |
| **Authentification** | Login inexistant ou mauvais mot de passe | Même message générique, `CONNEXION` `ECHEC` journalisé | `[OK / À compléter]` |
| **Contrôle d'accès** | Alternant accède directement à `?action=deleteUser` | HTTP `403`, événement `ACCES_REFUSE` journalisé | `[OK / À compléter]` |
| **CSRF** | Soumission POST avec jeton falsifié ou absent | HTTP `403`, événement `*_CSRF_INVALIDE` journalisé | `[OK / À compléter]` |
| **Injection SQL** | `' OR 1=1 --` dans login ou filtres `auditLogs` | Requête préparée neutralise l'injection | `[OK / À compléter]` |
| **XSS** | `<script>alert(1)</script>` dans login / commande / fichier | Échappé en HTML (`htmlspecialchars`), non exécuté | `[OK / À compléter]` |
| **Injection commande** | `toto; id` dans `createUser` / `resetPassword` | Rejeté par regex, journalisé en `ECHEC` | `[OK / À compléter]` |
| **Sudo `www-data`** | `sudo -u www-data sudo -n id` | Refusé par `sudo` (`I'm sorry www-data...`) | **Validé** |
| **Comptes système** | Tentative suppression/modif `root`, `www-data`, ou `kill` PID `1` / `mariadbd` | Refusé (`UID < 1000` / service protégé), journalisé | **Validé (CLI) / `[À compléter UI]`** |
| **Traversée F4** | Chemin `../../etc`, `/etc`, et symlink vers `/etc/passwd` | Refusés (`EACCES` hors périmètre), journalisés | **Validé (CLI) / `[À compléter UI]`** |
| **Confinement F5** | `id`, `cat /etc/shadow`, `sudo -n id` en tant qu'utilisateur normal | Exécuté sous `UID` utilisateur, refus noyau sur `/etc/shadow` et `sudo` | **Validé (CLI) / `[À compléter UI]`** |
| **Journalisation** | Vérification double trace MariaDB + `journalctl -t opspanel` | Traces concordantes, aucun mot de passe présent | `[OK / À compléter]` |

---

## 7. Décisions d'équipe consignées (RG09)

Chaque décision laissée libre par le cahier des charges est consignée ci-dessous avec sa justification :

| Décision | Choix retenu | Justification (1 ligne) |
| :--- | :--- | :--- |
| Durée du mode administrateur (F1) | `300` secondes (5 min), non renouvelée automatiquement | Laisse le temps d'exécuter une opération sensible sans exposer la session en cas d'absence prolongée. |
| Sort du dossier personnel à la suppression (F2) | Suppression récursive (`userdel -r`) après ressaisie exacte du login | Évite les répertoires orphelins tout en prévenant les suppressions accidentelles par double confirmation et mode admin. |
| Politique de robustesse des mots de passe (F2) | 10 à 128 caractères, sans `\r`, `\n` ni `\0` | Assure une longueur minimale robuste contre la force brute tout en protégeant la lecture ligne par ligne sur `stdin`. |
| Rôle autorisé pour `createGroup` (F2) | Réservé au rôle Administrateur (`min => 3`) | L'alternant délègue l'affectation dans des groupes pré-approuvés (`groups.allowed`) sans créer de nouveaux groupes Linux. |
| Lecture des métriques système (F3) | `/proc/{loadavg,uptime,meminfo}` en lecture directe ; `df -PT`, `who`, `ps -eo` avec format stable | Respecte la priorité au système de fichiers virtuel du noyau et stabilise la sortie des commandes sans alternative directe. |
| Rafraîchissement du tableau de bord (F3) | Balise `<meta http-equiv="refresh" content="15">` avec bouton de pause (`?auto=0`) | Assure une actualisation périodique sans dépendance JavaScript tout en laissant l'administrateur figer la vue si besoin. |
| Liste des processus et services protégés (F3) | Rejet systématique des `UID < 1000`, threads noyau (`PPid=2`) et liste nominative (`paie`, `mariadbd`, `apache2`, `sshd`, `systemd`...) | Protège les services indispensables au serveur et l'application critique de paie contre toute interruption. |
| Taille maximale et contrôle de type en édition (F4) | UTF-8 strict sans octet nul (`\0`), limité à `512 Kio` | Empêche la corruption de fichiers binaires et borne la consommation mémoire lors de l'écriture atomique. |
| Mécanisme anti-secret dans le journal d'audit (F5) | Filtrage par expressions régulières (`password=`, `--password`, `mysql -p`, pipe `chpasswd`/`sudo -S`, `Bearer`) avant `Audit::log()` | Empêche qu'un secret saisi malgré l'avertissement ne soit enregistré en clair dans MariaDB ou `syslog`. |
| Délai et taille maximale de sortie de l'invite (F5) | Timeout d'exécution `10 s`, sortie plafonnée à `32 Kio` avec mention de troncature | Empêche une commande interactive ou infinie de bloquer PHP ou de saturer l'affichage. |
| Changement de mot de passe du rôle `1` (3.1) | Route dédiée `changePassword` limitée au login de session après vérification du mot de passe actuel | Permet à l'utilisateur simple de changer son mot de passe OpsPanel et Linux sans jamais agir sur d'autres comptes. |
