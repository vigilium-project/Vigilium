# Mettre à jour Vigilium

Pour l'administrateur du serveur. La mise à jour est **toujours décidée et lancée par une
personne**, depuis une version publiée sur GitHub et signée.

```mermaid
flowchart LR
    G[Version publiée<br/>sur GitHub] -->|téléchargement, compte<br/>sans privilège| S[Serveur Vigilium]
    S --> V{Signature et<br/>empreinte valables ?}
    V -->|non| R[Refus, rien n'est touché]
    V -->|oui, puis confirmation| I[Sauvegarde et installation]
    I --> C{Les services<br/>répondent ?}
    C -->|oui| F[Terminé]
    C -->|non| A[Retour arrière automatique]
```

Le serveur ne contacte GitHub que lorsqu'on le lui demande, et n'a aucun jeton GitHub. Les blocs se collent tels quels dans
un terminal **root** (`sudo -i`) : rien à remplacer.

## En bref

Prévenir les utilisateurs : **les sessions en cours seront coupées**. Puis :

```bash
/opt/bastion/mettre-a-jour.sh --derniere
```

Le script cherche la dernière version, la télécharge, contrôle sa signature, puis demande de **taper le numéro affiché**
pour confirmer. Rien n'est à reconfigurer ensuite.

**Résultat attendu** : `Mise à jour réussie`, ou `Vigilium est à jour` s'il n'y a rien de nouveau.

| Message | Que faire |
| --- | --- |
| `--derniere` n'est pas reconnu (le mode d'emploi s'affiche) | Serveur installé avant la v0.9.1 : faire la section 1, une seule fois |
| `recherche impossible` | Le serveur ne joint pas GitHub : section 1, puis section 3 si le réseau l'interdit |
| Autre message | [Section 6](#6-messages-derreur) |

## 1. Préparer le serveur (une seule fois)

**Rien à faire** sur un serveur installé avec `installer.sh`, donc à partir de la v0.9.1. Pour un serveur plus ancien, trois blocs.

Le pare-feu du bastion interdit GitHub à root. L'ouvrir le temps du téléchargement :

```bash
if nft list table inet bastion >/dev/null 2>&1; then nft insert rule inet bastion sortie meta skuid 0 tcp dport 443 accept; fi; echo "RÉUSSI : sortie ouverte."
```

Coller ensuite le bloc de l'étape 1 du [guide d'installation](../../INSTALLATION.md#1-télécharger-et-contrôler) : il télécharge la
dernière version et la contrôle, sans rien installer. S'il affiche `RÉUSSI`, installer la clé de signature et les outils de cette
version, puis refermer le pare-feu :

```bash
(
set -eu
cd /root/vigilium/derniere
install -m 0644 signataires-verifies /etc/bastion/signataires-autorises
install -m 0755 deploy/scripts/mettre-a-jour.sh deploy/scripts/lib-maj.sh deploy/scripts/telecharger-version.sh deploy/scripts/verifier-bastion.sh deploy/scripts/changer-nom.sh deploy/scripts/regler-dns.sh /opt/bastion/
install -m 0644 deploy/dependances /opt/bastion/
install -D -m 0644 deploy/sysusers.d/bastion.conf /etc/sysusers.d/bastion.conf
systemd-sysusers
install -m 0644 deploy/systemd/bastion-version-telecharger.service /etc/systemd/system/
systemctl daemon-reload
if grep -q 'table inet bastion' /etc/nftables.conf 2>/dev/null; then
  cp /etc/nftables.conf /etc/nftables.conf.avant
  if ! grep -qE '^[[:space:]]*meta skuid "?bastion-maj"? tcp dport 443 accept' /etc/nftables.conf; then
    sed -i '/meta skuid "_chrony" tcp dport 4460 accept/a\        meta skuid "bastion-maj" tcp dport 443 accept' /etc/nftables.conf
  fi
  nft -c -f /etc/nftables.conf
  nft -f /etc/nftables.conf
fi
echo "RÉUSSI : serveur prêt. Coller maintenant le bloc de la section « En bref »."
)
```

`/etc/bastion/signataires-autorises` dit à qui le serveur fait confiance. Une mise à jour ne le modifie
jamais. Les scripts, eux, sont renouvelés par chaque mise à jour.

## 2. Contrôler sans installer

Pour savoir si une version est disponible et si le serveur est prêt à la recevoir, sans rien modifier :

```bash
/opt/bastion/mettre-a-jour.sh --verifier --derniere
```

Les notes de chaque version sont sur la page [Releases](https://github.com/vigilium-project/Vigilium/releases) du dépôt.
Une version marquée *Pre-release* n'est jamais proposée.

## 3. Installer une version copiée à la main

Pour un serveur sans aucun accès à GitHub. Sur un autre ordinateur, télécharger les trois fichiers de la
[dernière version](https://github.com/vigilium-project/Vigilium/releases/latest) : l'archive `vigilium-v…-linux-amd64.tar.gz`,
`SHA256SUMS` et `SHA256SUMS.sig`. Les copier, seuls, dans le dossier `/root/maj` du serveur, par SSH ou par clé USB. Puis :

```bash
/opt/bastion/mettre-a-jour.sh /root/maj/vigilium-v*-linux-amd64.tar.gz
```

Toujours lancer le script de `/opt/bastion`, jamais celui d'une archive : c'est lui qui décide si
l'archive est digne de confiance.

### Ce que fait le script

La signature contrôlée, il compare le serveur à la liste que la nouvelle version apporte (`deploy/dependances`) :
système essayé, puis présence et version de chaque dépendance. Au moindre écart, il s'arrête et le nomme, **avant**
d'arrêter les services. Corriger, le plus souvent par `apt-get update && apt-get -y full-upgrade`, puis relancer.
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
| Unités systemd et leurs réglages (`systemctl edit`), pare-feu, réglage de l'heure et du DNS | |

La clé du coffre et le certificat ne sont ni lus, ni copiés, ni modifiés. La base est seulement **complétée** : une
nouvelle version peut y ajouter des colonnes ou des tables, jamais en retirer. Un essai automatique le vérifie à
chaque modification du code, à partir de bases d'anciennes versions.

### Depuis une version d'avant la v0.14.0

Rien n'est perdu, mais des contrôles plus stricts peuvent bloquer un équipement. À regarder juste **après** la mise à jour :

- **Équipements SSH anciens.** Ceux qui ne connaissent que SHA-1 sont refusés, avec un message clair :
  [que faire](../administration/maintenance.md#anciens-équipements-ssh).
- **Plage des équipements.** Elle vaut maintenant pour toutes les consoles web, et pour les postes VNC sans mot de passe. Vérifier dans
  **Paramètres** qu'elle couvre leurs réseaux.
- **Rôles.** Le droit *Identifiants des équipements* pouvait être perdu en enregistrant un rôle. Ouvrir **Rôles** et le recocher
  si besoin.
- **Unités systemd.** Celles des services et de la mise à jour depuis le portail sont plus restreintes. Le script annonce les
  différences sans rien écraser : les reporter comme à la [section 4](#4-vérifier).
- **Nouvel outil.** `durcir-serveur.sh` n'est posé dans `/opt/bastion` qu'à la mise à jour suivante. Pour s'en servir avant, coller le
  bloc de l'étape 1 du [guide d'installation](../../INSTALLATION.md#1-télécharger-et-contrôler), puis :

```bash
install -m 0755 /root/vigilium/derniere/deploy/scripts/durcir-serveur.sh /opt/bastion/
```

### Depuis une version d'avant la v0.10.0

Le pare-feu, le nom, le certificat et la plage des équipements déjà en place ne changent pas : `BASTION_RESEAUX` vaut tant que la
plage n'est pas enregistrée dans la page **Paramètres**. Deux choses restent à faire, **après** la mise à jour :

- **Certificat.** Chaque équipement ouvert en console web a maintenant sa propre adresse (`c1.console.`, `c2.console.`...), que le
  certificat d'avant ne couvre pas. Pour un certificat auto-signé, suivre les blocs ci-dessous et garder le même nom. Pour un
  certificat d'une autorité, en demander un qui couvre aussi `*.console.` suivi du nom du bastion.
- **DNS.** Créer l'enregistrement `*.console.` suivi du nom du bastion, vers l'adresse du serveur.

La mise à jour a été jouée par le script d'avant, qui ne connaît pas les nouveaux outils. Les installer une fois : coller le
premier bloc de la [section 1](#1-préparer-le-serveur-une-seule-fois), puis celui de l'étape 1 du
[guide d'installation](../../INSTALLATION.md#1-télécharger-et-contrôler). S'il affiche `RÉUSSI`, coller :

```bash
install -m 0755 /root/vigilium/derniere/deploy/scripts/{changer-nom,regler-dns}.sh /opt/bastion/
if grep -q 'table inet bastion' /etc/nftables.conf 2>/dev/null; then nft -f /etc/nftables.conf; fi
/opt/bastion/changer-nom.sh
```

Le portail redémarre : les sessions en cours sont coupées. L'ancien certificat est gardé dans `/etc/bastion`, et remis si le
portail ne répond pas.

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
- La page **Santé du bastion** montre les deux services actifs et une chaîne intacte.
- Une session d'essai s'ouvre vers une cible.
- Si le script a signalé des unités systemd différentes, les comparer et reporter les nouveautés avec
  `systemctl edit`. Elles ne sont jamais écrasées, car elles portent la configuration du site.
- Une unité **nouvelle** est installée sans être lancée. Pour les vérifications automatiques :
  `sudo systemctl enable --now bastion-verifs.timer`.

## 5. Revenir en arrière

Si un défaut apparaît après une mise à jour réussie :

```bash
/opt/bastion/mettre-a-jour.sh --revenir "$(ls -d /var/backups/bastion/2*/ | tail -n 1)"
```

Ce bloc revient à la sauvegarde **la plus récente**. Le script annonce la version et demande de taper `REVENIR`. Pour une
sauvegarde plus ancienne, donner son dossier à la place : `ls /var/backups/bastion/` en montre la liste.

> **Conséquence.** La base revient à la date de la sauvegarde. Les comptes, les droits et les lignes de
> journal ajoutés depuis quittent la base active. L'état remplacé est conservé dans une nouvelle
> sauvegarde. Une révocation faite entre-temps est à refaire tout de suite.

Les sauvegardes ne sont jamais supprimées automatiquement. Elles contiennent la base, donc les
empreintes de mots de passe et les secrets chiffrés : les garder dans ce dossier réservé à root. La clé
du coffre n'y est pas ; elle se [sauvegarde à part](backup.md), hors ligne.

## 6. Messages d'erreur

| Message | Signification | Que faire |
| --- | --- | --- |
| recherche impossible | le serveur ne joint pas GitHub : pare-feu, réseau ou DNS | `journalctl -u bastion-version-telecharger -n 20`, puis section 1 ou section 3 |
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

Conditions : `mettre-a-jour.sh --derniere` fonctionne sur ce serveur, ce qui prouve que la recherche passe le pare-feu.

```bash
(
set -eu
mkdir -p /etc/systemd/system/bastion-portal.service.d /etc/systemd/system/bastion-gateway.service.d
printf '[Service]\nEnvironment=BASTION_MAJ_WEB=1\n' > /etc/systemd/system/bastion-portal.service.d/maj-web.conf
printf '[Service]\nEnvironment=BASTION_MAJ_WEB=1\nRuntimeDirectory=bastion-maj\n' > /etc/systemd/system/bastion-gateway.service.d/maj-web.conf
systemctl daemon-reload
systemctl restart bastion-gateway bastion-portal
systemctl enable --now bastion-version-installer.path bastion-version-telecharger.timer
systemctl start bastion-version-telecharger
journalctl -u bastion-version-telecharger -n 5 --no-pager
echo "RÉUSSI : la page Mise à jour du portail propose maintenant les nouvelles versions."
)
```

### Être seulement prévenu

Pour voir dans la page **Mise à jour** qu'une version est parue sur GitHub, sans donner au portail le pouvoir de la
faire installer : laisser `BASTION_MAJ_WEB` vide et n'activer que la recherche.

```bash
systemctl enable --now bastion-version-telecharger.timer
```

La version se trouve alors, déjà contrôlée, dans `/var/lib/vigilium-maj/depot/`. L'installer avec
`mettre-a-jour.sh --derniere`. Si la recherche échoue, la page en donne la cause.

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
systemctl disable --now bastion-version-installer.path bastion-version-telecharger.timer
rm -f /etc/systemd/system/bastion-portal.service.d/maj-web.conf /etc/systemd/system/bastion-gateway.service.d/maj-web.conf
systemctl daemon-reload
systemctl restart bastion-gateway bastion-portal
```
