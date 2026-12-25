# Mettre à jour Vigilium

Pour l'administrateur du serveur. La mise à jour est **toujours décidée et lancée par une
personne**, depuis une version publiée sur GitHub et signée.

```mermaid
flowchart LR
    G[Version publiée<br/>sur GitHub] -->|téléchargement| P[Poste<br/>d'administration]
    P -->|copie SSH| S[Serveur Vigilium]
    S --> V{Signature et<br/>empreinte valables ?}
    V -->|non| R[Refus, rien n'est touché]
    V -->|oui, puis confirmation| I[Sauvegarde et installation]
    I --> C{Les services<br/>répondent ?}
    C -->|oui| F[Terminé]
    C -->|non| A[Retour arrière automatique]
```

Par défaut, le serveur ne se connecte jamais à GitHub, et la mise à jour ne demande pas d'accès à Internet. On peut aussi
[préparer la mise à jour sur le portail](#7-mettre-à-jour-depuis-le-portail-facultatif). Dans les deux cas, le
serveur n'a aucun jeton GitHub.

## 1. Préparer le serveur (une seule fois)

À faire à la première installation, ou sur un serveur installé avant les versions numérotées. C'est le
moment où la confiance s'établit : tout ce qui suit repose sur l'empreinte contrôlée ici.

Copier dans un dossier du serveur les trois fichiers d'une version (section 2) et
`deploy/signataires-autorises`, pris dans le dépôt. Puis :

```bash
# 1. La liste des clés. Une seule ligne attendue par clé, de la forme
#    vigilium-release namespaces="vigilium-release" ssh-ed25519 ... Toute autre ligne : s'arrêter là.
grep -vE '^(#|$)' signataires-autorises

# 2. L'empreinte de la clé doit être celle notée à sa création, pas une valeur lue sur GitHub.
awk '/^vigilium-release /{print $3, $4}' signataires-autorises | ssh-keygen -lf -

# 3. La version elle-même. Les deux commandes doivent réussir.
ssh-keygen -Y verify -f signataires-autorises -I vigilium-release -n vigilium-release -s SHA256SUMS.sig < SHA256SUMS
sha256sum -c SHA256SUMS

# 4. Seulement alors, installer la clé et les scripts de cette version vérifiée.
tar xzf vigilium-vX.Y.Z-linux-amd64.tar.gz
sudo install -m 0644 -o root -g root signataires-autorises /etc/bastion/signataires-autorises
sudo install -m 0755 -o root -g root vigilium-vX.Y.Z/deploy/scripts/{mettre-a-jour,lib-maj,verifier-bastion}.sh /opt/bastion/
sudo install -m 0644 -o root -g root vigilium-vX.Y.Z/deploy/dependances /opt/bastion/
```

`/etc/bastion/signataires-autorises` dit à qui le serveur fait confiance. Une mise à jour ne le modifie
jamais. Les scripts, eux, sont renouvelés par chaque mise à jour.

## 2. Récupérer la version

Sur le poste d'administration, ouvrir la page **Releases** du dépôt, lire les notes, puis télécharger
les trois fichiers de la version :

| Fichier | Rôle |
| --- | --- |
| `vigilium-vX.Y.Z-linux-amd64.tar.gz` | l'application |
| `SHA256SUMS` | l'empreinte de l'application |
| `SHA256SUMS.sig` | la signature de l'empreinte |

Une version marquée *Pre-release* sert aux essais. Les copier ensemble sur le serveur :

```bash
scp vigilium-vX.Y.Z-linux-amd64.tar.gz SHA256SUMS SHA256SUMS.sig administrateur@bastion.exemple.lan:maj/
```

## 3. Contrôler, puis installer

Prévenir les utilisateurs : **les sessions en cours seront coupées**.

```bash
cd ~/maj
sudo /opt/bastion/mettre-a-jour.sh --verifier vigilium-vX.Y.Z-linux-amd64.tar.gz   # ne modifie rien
sudo /opt/bastion/mettre-a-jour.sh            vigilium-vX.Y.Z-linux-amd64.tar.gz
```

Toujours lancer le script de `/opt/bastion`, jamais celui d'une archive : c'est lui qui décide si
l'archive est digne de confiance.

La signature contrôlée, il compare le serveur à la liste que la nouvelle version apporte (`deploy/dependances`) :
système essayé, puis présence et version de chaque dépendance. Au moindre écart, il s'arrête et le nomme, **avant**
d'arrêter les services. Corriger, le plus souvent par `sudo apt update && sudo apt full-upgrade`, puis relancer.
`--forcer` accepte un système non essayé, jamais une dépendance absente ou trop ancienne.

Il demande ensuite de taper le numéro de la version, puis :

1. arrête les services et sauvegarde l'application, la base et les unités systemd dans
   `/var/backups/bastion/<date>/` ;
2. joue la migration sur une **copie** de la base et contrôle le journal d'audit ;
3. installe, redémarre et vérifie que les deux services répondent ;
4. en cas d'échec, remet l'ancienne version et l'ancienne base.

### Ce qui est conservé

Rien n'est à ressaisir après une mise à jour :

| Conservé tel quel | Remplacé |
| --- | --- |
| Comptes, mots de passe, TOTP, clés FIDO2, rôles et groupes | Le programme `/opt/bastion/bastion` |
| Cibles, identifiants chiffrés, empreintes épinglées, autorisations, plages horaires | Les scripts de `/opt/bastion` |
| Réglages du portail, journal d'audit, enregistrements | La liste des dépendances |
| `/etc/bastion` : clé du coffre, certificat, liste des signataires, annuaire | |
| Unités systemd et leurs réglages (`systemctl edit`), pare-feu, réglage de l'heure | |

La clé du coffre et le certificat ne sont ni lus, ni copiés, ni modifiés. La base est seulement **complétée** : une
nouvelle version peut y ajouter des colonnes ou des tables, jamais en retirer. Un essai automatique le vérifie à
chaque modification du code, à partir de bases d'anciennes versions.

### Depuis une version d'avant la v0.9.0

Les données sont gardées, mais deux règles ont changé. À contrôler **avant** d'ouvrir le portail aux utilisateurs :

- **Approbations supprimées.** Une autorisation qui exigeait l'accord d'un tiers donne maintenant accès directement.
  Revoir ces autorisations, ou les désactiver avant la mise à jour.
- **Une cible, un seul type.** Une cible VNC des toutes premières versions qui avait aussi une console web ne propose
  plus que le VNC. Recréer la console comme une cible de type web.
- **Lecture seule tenue en SSH et en console web.** Le droit « Clavier et souris » n'était imposé qu'en VNC ;
  il l'est maintenant partout. Une autorisation SSH ou web sans ce droit qui servait à agir (frappes SSH,
  envois web) ne le permet plus. Cocher « Clavier et souris » là où la personne doit pouvoir agir, la laisser
  décochée pour une vraie lecture seule.

## 4. Vérifier

- La page **Mise à jour** du portail affiche la nouvelle version et des vérifications sans point « à corriger ».
- La page **Supervision** montre les deux services actifs et un journal intact.
- Une session d'essai s'ouvre vers une cible.
- Si le script a signalé des unités systemd différentes, les comparer et reporter les nouveautés avec
  `systemctl edit`. Elles ne sont jamais écrasées, car elles portent la configuration du site.
- Une unité **nouvelle** est installée sans être lancée. Pour les vérifications automatiques :
  `sudo systemctl enable --now bastion-verifs.timer`.

## 5. Revenir en arrière

Si un défaut apparaît après une mise à jour réussie :

```bash
sudo ls /var/backups/bastion/
sudo /opt/bastion/mettre-a-jour.sh --revenir /var/backups/bastion/<date>
```

> **Conséquence.** La base revient à la date de la sauvegarde. Les comptes, les droits et les lignes de
> journal ajoutés depuis quittent la base active. L'état remplacé est conservé dans une nouvelle
> sauvegarde. Une révocation faite entre-temps est à refaire tout de suite.

Les sauvegardes ne sont jamais supprimées automatiquement. Elles contiennent la base, donc les
empreintes de mots de passe et les secrets chiffrés : les garder dans ce dossier réservé à root. La clé
du coffre n'y est pas ; elle se [sauvegarde à part](backup.md), hors ligne.

## 6. Messages d'erreur

| Message | Signification | Que faire |
| --- | --- | --- |
| signature refusée | la version n'est pas signée par une clé autorisée | **Ne pas installer.** Télécharger de nouveau depuis GitHub. Si l'erreur persiste, le traiter comme un incident de sécurité |
| vide ou contient une ligne inattendue | `/etc/bastion/signataires-autorises` n'a pas la forme prévue | refaire la section 1 ; si personne n'y a touché, le traiter comme un incident |
| pas un fichier ordinaire | un lien se trouve à la place d'un fichier de données | possible intrusion : ne pas mettre à jour, examiner le serveur |
| empreinte refusée | l'archive est abîmée ou modifiée | **Ne pas installer.** Télécharger de nouveau |
| pas plus récente | version identique ou plus ancienne | vérifier la version voulue ; `--forcer` seulement en connaissance de cause |
| la nouvelle version refuse la base, ou le journal d'audit est rompu | l'essai sur la copie a échoué ; rien n'a été modifié | lancer `bastion audit-verify` ; un journal rompu est un incident à examiner d'abord |
| retour arrière réussi | la nouvelle version ne démarrait pas ; l'ancienne tourne | lire `journalctl -t bastion`, ouvrir un ticket |
| RETOUR ARRIÈRE EN ÉCHEC | les services ne répondent pas | intervention manuelle : [restaurer](restore.md#si-le-script-de-mise-à-jour-a-échoué) |

Codes de sortie, pour un outil de supervision : `0` réussite, `1` refus sans changement, `2` mauvais usage, `3`
abandon à la confirmation, `4` échec avec la version précédente remise, `5` intervention requise.

## 7. Mettre à jour depuis le portail (facultatif)

Désactivé par défaut. Une fois activé :

1. un service sans privilège cherche chaque jour une version sur GitHub, la télécharge et contrôle sa signature ;
2. la page **Mise à jour** la propose à l'administrateur complet, qui l'installe avec un facteur frais : un code TOTP, ou un code reçu par e-mail si l'administrateur a autorisé l'e-mail pour les actions sensibles ;
3. la passerelle vérifie la personne, inscrit la demande au journal et transmet le **numéro** de version, rien
   d'autre ;
4. un service root lance `mettre-a-jour.sh`, qui refait tous les contrôles de la section 3, sauvegarde, installe et
   revient en arrière en cas d'échec. La page affiche le résultat.

Rien ne s'installe sans cette demande : il n'y a pas de mise à jour automatique.

> [!IMPORTANT]
> **À peser avant d'activer.** Le serveur gagne une sortie vers Internet. Qui prend le compte et le téléphone d'un
> administrateur complet peut déclencher l'installation d'une version, mais seulement signée et plus récente. Sur un
> réseau isolé, garder la procédure manuelle.

Conditions : dépôt GitHub public, section 1 faite, sortie TCP 443 permise au seul compte `bastion-maj` (ligne en
commentaire dans [`deploy/bastion.nft`](../../deploy/bastion.nft)).

```bash
# Dans le dossier de la version installée (le compte bastion-maj est créé ici)
sudo install -m 0644 deploy/sysusers.d/bastion.conf /etc/sysusers.d/bastion.conf
sudo systemd-sysusers

sudo systemctl edit bastion-portal
#   [Service]
#   Environment=BASTION_MAJ_WEB=1
sudo systemctl edit bastion-gateway
#   [Service]
#   Environment=BASTION_MAJ_WEB=1
#   RuntimeDirectory=bastion-maj

sudo systemctl restart bastion-gateway bastion-portal
sudo systemctl enable --now bastion-version-installer.path bastion-version-telecharger.timer
sudo systemctl start bastion-version-telecharger        # première recherche, sans attendre
journalctl -u bastion-version-telecharger -n 5
```

### Être seulement prévenu

Pour voir dans la page **Mise à jour** qu'une version est parue sur GitHub, sans donner au portail le pouvoir de la
faire installer : ouvrir la même sortie TCP 443, laisser `BASTION_MAJ_WEB` vide et n'activer que la recherche.

```bash
sudo systemctl enable --now bastion-version-telecharger.timer
```

La version se trouve alors, déjà contrôlée, dans `/var/lib/vigilium-maj/depot/`. L'installer selon la section 3. Si
la recherche échoue, la page en donne la cause.

### Suivre une installation demandée

`RuntimeDirectory=bastion-maj` crée `/run/bastion-maj`, où seule la passerelle peut déposer une demande.

| Résultat affiché | Signification |
| --- | --- |
| Installée | La nouvelle version tourne. Une unité systemd à comparer est signalée ici |
| Refusée, rien n'a changé | Signature, empreinte, version ou espace disque. La raison suit |
| Annulée, version précédente remise | La nouvelle version ne démarrait pas, ou l'installation a été interrompue |
| Intervention requise sur le serveur | Le retour arrière a échoué : [restaurer](restore.md#si-le-script-de-mise-à-jour-a-échoué) |
| Interrompue | Aucune nouvelle après une heure, par exemple après une coupure de courant : contrôler les services |

Le détail est dans `journalctl -u bastion-version-installer`. Pour désactiver :

```bash
sudo systemctl disable --now bastion-version-installer.path bastion-version-telecharger.timer
```

puis retirer les lignes ajoutées aux deux services et la règle du pare-feu.
