# Publier une version

Pour la personne qui publie Vigilium. GitHub contrôle et compile ; **la signature se fait sur le poste
de la personne qui publie, avec une clé que GitHub ne connaît pas**. Un compte GitHub piraté ne suffit donc
pas à faire installer une version par les serveurs. La signature ne vaut cependant que ce que vaut la
relecture qui la précède : signer un code qu'on n'a pas relu, c'est signer aussi ce qu'un pirate y aurait mis.

## 1. Créer la clé de signature (une seule fois)

Sur le poste de la personne qui publie, dans l'invite de commandes `cmd` (Windows 10 ou 11, OpenSSH est
fourni). Dans PowerShell, remplacer `%USERPROFILE%` par `$HOME` :

```bat
ssh-keygen -t ed25519 -C vigilium-release -f "%USERPROFILE%\.ssh\vigilium-release"
```

- Choisir une **phrase secrète longue**, et la ranger dans un gestionnaire de mots de passe.
- Noter l'empreinte affichée (`SHA256:...`) : elle servira à préparer chaque serveur.
- Garder une copie du fichier `vigilium-release` hors ligne (clé USB chiffrée, coffre).
- Ne jamais déposer ce fichier sur GitHub, ni dans les secrets GitHub, ni sur un serveur, ni l'envoyer.

Afficher ensuite la clé **publique** :

```bat
type "%USERPROFILE%\.ssh\vigilium-release.pub"
```

L'inscrire à la fin de `deploy/signataires-autorises` par une pull request, sous cette forme :

```text
vigilium-release namespaces="vigilium-release" ssh-ed25519 AAAA...
```

Vérifier aussi les [réglages du dépôt](github.md) : `main` et les étiquettes `v*` protégées, versions publiées
immuables.

## 2. Choisir le numéro

| Changement | Exemple |
| --- | --- |
| Correction, sans rien changer d'autre | `v0.9.0` devient `v0.9.1` |
| Nouvelle fonction ou migration de base | `v0.9.1` devient `v0.10.0` |
| Version d'essai, à ne pas mettre en service | `v0.10.0-rc.1` |

`v1.0.0` est réservée à la première version validée par un test d'intrusion externe.

Si le schéma de base a changé depuis la version précédente, vérifier que `internal/db/testdata/` contient une base figée
à ce schéma (`base-vN.sql`, une ligne au moins par table). C'est elle qui prouvera que les prochaines mises à jour
gardent la configuration des serveurs installés avec cette version.

## 3. Préparer

1. Dans une pull request, décrire la version dans `CHANGELOG.md` sous un titre
   `## vX.Y.Z (AAAA-MM-JJ)` : ce qui change, l'effet sur la base, ce que l'administrateur doit faire.
2. Attendre que tous les contrôles soient au vert, relire, fusionner.
3. Poser l'étiquette sur `main` :

```bash
git switch main && git pull
git tag vX.Y.Z
git push origin vX.Y.Z
```

Étiquette simple, sans `-a` : une étiquette annotée publierait le nom et l'adresse e-mail réglés dans Git. Les notes
de version viennent de `CHANGELOG.md`, et l'authenticité vient de la signature de la section 5.

Chaque archive contient `SBOM.cdx.json`, l'inventaire de ses composants. Le brouillon reçoit une attestation de provenance, qui dit
quel code et quelle tâche l'ont produit. Elle ne remplace pas la signature :

```bash
gh attestation verify ARCHIVE --repo vigilium-project/Vigilium
```

GitHub rejoue les contrôles, compile, et crée un **brouillon** dans *Releases*. Il refuse si l'étiquette
n'est pas sur `main`, si les notes manquent ou si aucune clé n'est inscrite.

## 4. Relire et reconstruire

À faire sous Linux, dans une machine virtuelle ou un WSL **qui ne contient pas la clé de signature** : le
script de construction vient du dépôt, il n'a pas à s'exécuter à côté d'elle.

```bash
git fetch --tags
git log --stat vPRECEDENTE..vX.Y.Z          # chaque changement doit être connu
git diff vPRECEDENTE..vX.Y.Z -- . ':!docs'  # et relu, surtout deploy/, outils/, .github/ et go.mod
git checkout vX.Y.Z
outils/construire-archive.sh vX.Y.Z /tmp/version
```

`vPRECEDENTE` est la dernière version signée. Pour la toute première, relire l'ensemble du dépôt. L'archive est reproductible : le fichier
`/tmp/version/SHA256SUMS` obtenu doit être **identique** à celui du brouillon GitHub, sans une ligne de
plus. S'ils diffèrent, ne pas signer.

```bash
cmp /tmp/version/SHA256SUMS SHA256SUMS && echo identique
```

## 5. Signer et publier

Signer le `SHA256SUMS` **reconstruit**, copié sur le poste qui détient la clé, dans `cmd` :

```bat
ssh-keygen -Y sign -f "%USERPROFILE%\.ssh\vigilium-release" -n vigilium-release SHA256SUMS
```

Ajouter le fichier `SHA256SUMS.sig` obtenu au brouillon (*Edit*, glisser le fichier), puis *Publish
release*. Dans *Actions*, attendre que *Vérifier la publication* soit vert : sinon, les serveurs refuseront cette version.
Terminer par `mettre-a-jour.sh --verifier --derniere` sur un serveur d'essai.

**Les guides n'ont pas à être modifiés à chaque version** : leurs blocs cherchent eux-mêmes la dernière. En revanche, GitHub
affiche les guides de `main`, et leurs blocs installent la dernière version **publiée**. Si une pull request change un
script et le guide qui l'utilise, publier une version sans attendre : d'ici là, le guide affiché ne correspond pas à l'archive.

## 6. Clé perdue ou compromise

1. Compromise : retirer sa ligne de `/etc/bastion/signataires-autorises` sur **chaque serveur**, tout de
   suite. C'est ce fichier qui compte, pas celui du dépôt.
2. Créer une nouvelle clé (section 1) et l'inscrire dans le dépôt par une pull request, dans
   `deploy/signataires-autorises` et à l'étape 1 d'`INSTALLATION.md` (`verifier-doc.sh` refuse un écart).
3. Installer la nouvelle liste sur chaque serveur ([mise à jour, section 1](upgrade.md#1-préparer-le-serveur-une-seule-fois)).
4. Compromise : contrôler les versions publiées depuis la date probable de la fuite.
