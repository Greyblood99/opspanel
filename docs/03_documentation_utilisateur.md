# Guide d'utilisation OpsPanel — Manuel de l'alternant

**Public :** Alternants et utilisateurs du service informatique d'EXPERTY  
**Adresse de l'application :** `http://192.168.56.101` *(ou nom d'hôte interne)*  

---

## Avant de commencer : comprendre les deux comptes
Sur OpsPanel, il existe deux types de comptes distincts :
1. **Ton compte OpsPanel** : sert à te connecter à l'interface web (rôle **Utilisateur**, **Alternant** ou **Administrateur**).
2. **Les comptes Linux du serveur** : ce sont les vrais comptes utilisateurs de la machine Linux (créés pour accéder aux fichiers et dossiers).

> **Important :** Ne communique jamais ton mot de passe et ne saisis jamais de mot de passe dans l'invite de commande.

---

## Fiche 1 — Se connecter et se déconnecter

1. Ouvre ton navigateur et va sur la page de connexion OpsPanel (`index.php?action=login`).
2. Saisis ton **Login OpsPanel** et ton **Mot de passe**, puis clique sur **Connexion**.
   - En tant qu'**Alternant** (ou Administrateur), tu arrives sur le **Tableau de bord système**.
   - En tant qu'**Utilisateur**, tu arrives directement sur ton **Gestionnaire de fichiers**.
3. Pour fermer ta session quand tu as terminé, clique toujours sur **Déconnexion** en haut de la page.

> **[CAPTURE À INSÉRER : Page de connexion OpsPanel]**

### Changer son propre mot de passe
- Si tu es connecté en **Utilisateur**, clique sur **Changer mon mot de passe** en haut de la page.
- Tu peux modifier ton mot de passe OpsPanel (et ton mot de passe Linux associé s'il existe) en saisissant d'abord ton mot de passe actuel puis deux fois le nouveau mot de passe (**10 caractères minimum**).

---

## Fiche 2 — Créer un compte utilisateur Linux

**Quand l'utiliser :** Lorsqu'un nouvel employé a besoin d'un accès sur le serveur Linux.

1. Depuis le menu en haut du tableau de bord, clique sur **Créer un utilisateur**.
2. Remplis les champs :
   - **Nom d'utilisateur Linux** : uniquement des lettres minuscules, chiffres, `-` ou `_` (entre 3 et 32 caractères, commençant par une lettre, ex. `jdupont`).
   - **Groupe** : choisis le groupe dans la liste déroulante (ex. `comptabilite`).
   - **Mot de passe initial** : saisis au moins **10 caractères**.
3. Clique sur **Créer l'utilisateur**.
4. Un message confirme `Utilisateur Linux créé avec succès.` (son dossier personnel `/home/<login>` est créé automatiquement).

> **[CAPTURE À INSÉRER : Formulaire « Créer un utilisateur Linux » avec message de succès]**

---

## Fiche 3 — Réinitialiser un mot de passe oublié

**Quand l'utiliser :** Lorsqu'un utilisateur a oublié son mot de passe Linux.

1. Depuis le menu en haut, clique sur **Réinitialiser un mot de passe**.
2. Saisis le **Login** Linux de la personne concernée (ex. `jdupont`).
3. Saisis le **Nouveau mot de passe** (10 caractères minimum) puis confirme-le dans le second champ.
4. Clique sur **Réinitialiser**.
5. Communique le mot de passe temporaire à l'utilisateur de vive voix ou par un canal sécurisé, et invite-le à le changer ensuite.

> **[CAPTURE À INSÉRER : Formulaire « Réinitialiser un mot de passe Linux »]**

---

## Fiche 4 — Ajouter un utilisateur à un groupe secondaire

**Quand l'utiliser :** Lorsqu'un collaborateur change de service ou doit accéder aux fichiers partagés d'un autre groupe.

1. Clique sur **Ajouter à un groupe** dans le menu en haut.
2. Saisis le **Login** de l'utilisateur Linux.
3. Sélectionne le **Groupe** souhaité dans la liste.
4. Clique sur **Ajouter**.
5. Si l'utilisateur est déjà dans ce groupe ou si le groupe n'est pas autorisé, OpsPanel affiche un message d'erreur explicite.

> **[CAPTURE À INSÉRER : Formulaire « Ajouter un utilisateur à un groupe »]**

---

## Fiche 5 — Surveiller le serveur avec le tableau de bord

**Quand l'utiliser :** Pour vérifier qu'il reste de la place disque, contrôler la mémoire ou repérer un programme qui consomme trop de ressources.

1. Clique sur **Tableau de bord**. La page se met à jour automatiquement toutes les 15 secondes (tu peux cliquer sur **Mettre en pause** si besoin).
2. Vérifie les 4 blocs :
   - **Charge et disponibilité** : temps depuis le dernier démarrage (`Uptime`), charge CPU moyenne et sessions ouvertes.
   - **Mémoire** : regarde toujours la ligne **Disponible (`MemAvailable`)** (c'est la mémoire réellement disponible pour les applications, incluant le cache libérable — contrairement à `MemFree`).
   - **Espace disque par partition** : vérifie la colonne **Occupation**.
   - **Top 20 processus** : liste les 20 programmes qui utilisent le plus de mémoire.
3. **Alerte rouge (`> 80 %`)** : si la mémoire ou une partition passe au rouge au-delà de 80 %, préviens le responsable informatique.

> **[CAPTURE À INSÉRER : Tableau de bord système avec ses 4 sections]**

---

## Fiche 6 — Parcourir et modifier des fichiers (Gestionnaire de fichiers)

**Quand l'utiliser :** Pour retrouver un fichier dans un dossier utilisateur, le corriger ou créer un répertoire.

### Étape 1 : Ouvrir la session Linux
1. Clique sur **Gestionnaire de fichiers**.
2. Saisis ton **Compte Linux** (ex. `jeremie` ou ton login personnel) et ton **Mot de passe Linux**, puis clique sur **Ouvrir la session Linux**.
   - *Rappel :* Tes droits sont exactement ceux de ton compte Linux. Si tu essaies d'ouvrir le dossier d'un autre utilisateur sans autorisation Linux, le système te refusera l'accès.

> **[CAPTURE À INSÉRER : Écran d'authentification Linux du gestionnaire de fichiers]**

### Étape 2 : Naviguer et modifier
- **Naviguer** : clique sur le nom d'un dossier pour l'ouvrir, ou utilise le **Fil d'Ariane** en haut pour revenir en arrière.
- **Créer** : utilise les champs **Nouveau dossier** ou **Nouveau fichier** puis valide.
- **Modifier un fichier texte** : clique sur **Éditer** en face du fichier, modifie le texte puis clique sur **Enregistrer (atomique)**. *(Les fichiers binaires ou de plus de 512 Kio sont refusés.)*
- **Renommer / Déplacer** : clique sur **Renommer/Déplacer**, indique le dossier de destination relatif et le nouveau nom.
- **Supprimer** : clique sur **Supprimer**, coche la case de confirmation puis valide. *(La suppression d'un dossier non vide est réservée à l'administrateur.)*

> **[CAPTURE À INSÉRER : Liste des fichiers avec fil d'Ariane et actions]**

---

## Fiche 7 — Utiliser l'invite de commande

**Quand l'utiliser :** Uniquement pour un besoin ponctuel qu'aucune autre page d'OpsPanel ne couvre (ex. vérifier un droit précis avec `ls -la` ou `id`).

1. Clique sur **Invite de commande**.
2. Si ta session Linux n'est pas encore ouverte, saisis ton compte et mot de passe Linux.
3. Tape ta commande dans le champ prévu (ex. `ls -la` ou `cd sous_dossier`) puis clique sur **Exécuter**.
4. Le dossier courant reste mémorisé d'une commande à l'autre.
5. **Règles à respecter :**
   - N'écris **jamais** de mot de passe ou de secret dans une commande.
   - Les commandes interactives (comme `nano` ou `top`) ne fonctionnent pas ici (délai maximal de 10 secondes).
   - Tu ne peux pas utiliser `sudo` ni lire des fichiers système protégés : tes actions s'exécutent uniquement sous ton propre compte Linux.

> **[CAPTURE À INSÉRER : Invite de commande avec résultat de `id` et d'un refus noyau]**

---

## Fiche 8 — Opérations réservées à l'Administrateur (pour référence)

L'Administrateur dispose en plus du menu **Administration** et du **Mode administrateur** (qui nécessite de ressaisir son mot de passe et reste actif 5 minutes) pour :
- **Créer un groupe** et **changer le groupe principal** d'un utilisateur (mode admin) ;
- **Supprimer un compte Linux** (mode admin + double saisie du login) ;
- **Arrêter un processus** qui s'emballe depuis le tableau de bord (mode admin + confirmation affichant le nom du processus, avec refus des services protégés) ;
- **Consulter le journal d'audit** filtré par période, acteur, type d'action et résultat.

> **[CAPTURE À INSÉRER : Page Administration et Journal d'audit filtré]**
