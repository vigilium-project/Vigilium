# Installer Vigilium

Première installation sur un serveur Ubuntu neuf. Pour une installation existante, suivre
[la mise à jour](docs/procedures/upgrade.md).

> [!IMPORTANT]
> Logiciel en développement, fourni sans garantie. Un audit de sécurité indépendant est recommandé avant un
> usage en production. Commencer par une machine virtuelle d'essai.

Les commandes se lancent en root (`sudo -i`). Les noms et adresses sont des exemples.

## 1. Prérequis

- [ ] Ubuntu Server 24.04 ou 26.04, processeur x86-64, à jour, consacré au bastion.
- [ ] Les [serveurs de temps publics](docs/administration/maintenance.md#heure-du-serveur) joignables : TCP 4460 et UDP 123 vers
  Internet. Sans heure juste, les codes TOTP sont refusés et **personne ne peut se connecter**.
- [ ] Un nom DNS, par exemple `bastion.exemple.lan`.
- [ ] Si l'on ouvre des consoles web : un second nom, `console.bastion.exemple.lan`, vers le même serveur.
- [ ] Un certificat TLS au format PEM qui couvre **tous ces noms**. Un certificat auto-signé convient pour un essai.
- [ ] La liste des réseaux : postes d'administration, utilisateurs, cibles.
- [ ] Un endroit hors du serveur pour conserver la clé du coffre.

Les services sont bornés à 1,5 Gio de mémoire à eux deux. L'espace disque dépend surtout des enregistrements :
prévoir large et surveiller la page **Supervision** les premières semaines.

## 2. Obtenir et contrôler l'application

### Depuis une version publiée (recommandé)

Télécharger l'archive, `SHA256SUMS` et `SHA256SUMS.sig` depuis la page **Releases** du dépôt. Prendre
`deploy/signataires-autorises` **dans le dépôt, pas dans l'archive** : une archive piégée contiendrait la clé du
pirate.

```bash
# 1. Une ligne par clé, commençant par « vigilium-release namespaces= », et rien d'autre.
grep -vE '^(#|$)' signataires-autorises

# 2. L'empreinte de la clé, à comparer avec celle obtenue par un autre moyen que GitHub.
awk '/^vigilium-release /{print $3, $4}' signataires-autorises | ssh-keygen -lf -

# 3. La signature, puis l'archive.
ssh-keygen -Y verify -f signataires-autorises -I vigilium-release -n vigilium-release -s SHA256SUMS.sig < SHA256SUMS
sha256sum -c SHA256SUMS

# 4. Seulement si tout a réussi :
tar xzf vigilium-vX.Y.Z-linux-amd64.tar.gz
cp signataires-autorises vigilium-vX.Y.Z/signataires-verifies
cd vigilium-vX.Y.Z
```

Un seul contrôle en échec : ne pas continuer.

### Depuis le code source (développement)

Sur une machine de travail avec Go, **pas sur le serveur** :

```bash
GOTOOLCHAIN=go1.27.5 CGO_ENABLED=0 go build -trimpath -o bastion ./cmd/bastion
```

Le binaire annonce alors la version « dev ». Une mise à jour signée pourra ensuite le remplacer.

### Vérifier le serveur avant d'installer

```bash
apt install chrony                                 # service de temps, déjà présent sous Ubuntu 26.04
bash deploy/scripts/regler-heure.sh --public       # quatre serveurs publics authentifiés
bash deploy/scripts/verifier-bastion.sh --prerequis
```

Le dernier script ne modifie rien. Il contrôle le système, la version de chaque dépendance, l'heure, l'espace disque, la
mémoire et le port 443. Traiter chaque ligne « À CORRIGER » avant de continuer. Les autres composants
sont compilés dans le programme : il n'y a ni base de données, ni serveur web, ni Go à installer.

## 3. Installer les fichiers et les comptes

```bash
install -D -m 0755 bastion /opt/bastion/bastion
install -m 0755 deploy/scripts/{mettre-a-jour,lib-maj,maj-systeme,test-restauration,telecharger-version,installer-version,verifier-bastion,regler-heure}.sh /opt/bastion/
install -m 0644 INSTALLATION.md deploy/dependances /opt/bastion/

install -D -m 0644 deploy/sysusers.d/bastion.conf /etc/sysusers.d/bastion.conf
systemd-sysusers
```

### Déposer les secrets

```bash
install -d -m 0700 /etc/bastion /etc/bastion/tls

# Clé du coffre : à générer UNE seule fois.
( umask 077; /opt/bastion/bastion genkey > /etc/bastion/vault-key )
chmod 0400 /etc/bastion/vault-key

# Clés autorisées à signer une mise à jour : la liste contrôlée à l'étape 2.
install -m 0644 signataires-verifies /etc/bastion/signataires-autorises

# Certificat (chaîne complète) et clé privée.
install -m 0400 /chemin/certificat.pem /etc/bastion/tls/cert.pem
install -m 0400 /chemin/cle-privee.pem /etc/bastion/tls/key.pem
```

> [!CAUTION]
> Copier tout de suite `/etc/bastion/vault-key` **hors du serveur**, dans un coffre ou sur un support chiffré.
> Sans elle, tous les mots de passe de cibles et tous les enregistrements sont perdus, sauvegardes comprises.

Depuis le code source, l'étape 2 n'a pas eu lieu : ne pas installer de liste de signataires pour l'instant.

## 4. Démarrer les services

```bash
install -m 0644 deploy/systemd/bastion-*.{service,timer,path} /etc/systemd/system/
systemctl daemon-reload
systemctl edit bastion-portal
```

Indiquer le nom du bastion, puis enregistrer :

```ini
[Service]
Environment=BASTION_HOST=bastion.exemple.lan
```

Pour des consoles web, déclarer aussi leurs réseaux, sinon tout accès web est refusé
(`systemctl edit bastion-gateway`) :

```ini
[Service]
Environment=BASTION_RESEAUX=10.10.20.0/24
```

```bash
systemctl enable --now bastion-gateway bastion-portal bastion-maj.timer bastion-verifs.timer
```

Les unités `bastion-version-*` restent inactives : elles servent à la
[mise à jour depuis le portail](docs/procedures/upgrade.md#7-mettre-à-jour-depuis-le-portail-facultatif), facultative.

Tous les réglages : [CONFIGURATION.md](CONFIGURATION.md).

## 5. Pare-feu

Le modèle `deploy/bastion.nft` n'accepte en entrée que le portail (443) et le SSH d'administration (22), et ne
laisse sortir que les flux utiles. **Adapter d'abord** ses lignes `define`, `admin_ssh` et `depots_apt` :
[réseau et pare-feu](docs/architecture/network.md).

```bash
cp deploy/bastion.nft /etc/bastion.nft
nano /etc/bastion.nft
nft -c -f /etc/bastion.nft                         # contrôle de syntaxe, n'applique rien
```

Appliquer avec un retour arrière automatique au bout de 5 minutes, pour ne pas perdre l'accès SSH :

```bash
{ echo 'flush ruleset'; nft list ruleset; } > /etc/bastion-precedent.nft
sh -c '(sleep 300 && nft -f /etc/bastion-precedent.nft) & echo $! > /run/nft-revert.pid'
nft -f /etc/bastion.nft
```

Ouvrir une **nouvelle** connexion SSH. Si elle répond, annuler le retour arrière et rendre la règle permanente :

```bash
kill "$(cat /run/nft-revert.pid)"
cp -n /etc/nftables.conf /etc/nftables.conf.origine
{ echo 'flush ruleset'; cat /etc/bastion.nft; } > /etc/nftables.conf
nft -c -f /etc/nftables.conf && systemctl enable nftables
/opt/bastion/regler-heure.sh --public              # l'heure passe toujours, pare-feu en place
```

## 6. Créer le premier administrateur

```bash
/opt/bastion/bastion user-add admin "Prénom Nom"
/opt/bastion/bastion full-admin-grant admin
```

Le mot de passe provisoire s'affiche une seule fois et vaut 24 heures. À la première connexion, le bastion fait
inscrire un code TOTP puis choisir un mot de passe.

Cette commande n'existe que sur le serveur : le portail ne peut jamais créer d'administrateur complet. Réserver
ce rôle à l'installation et aux urgences, avec deux comptes au plus, et créer ensuite des comptes nominatifs aux
[rôles séparés](docs/administration/users-and-roles.md).

## 7. Vérifier

```bash
/opt/bastion/verifier-bastion.sh                       # « Rien à corriger »
/opt/bastion/bastion audit-verify                      # journal intact
/opt/bastion/bastion version
journalctl -t bastion -p err --since -10min            # rien
```

Depuis un poste autorisé, ouvrir `https://bastion.exemple.lan`, se connecter, puis contrôler la page
**Mise à jour**, qui reprend ces vérifications toutes les 15 minutes. Créer une cible d'essai et ouvrir une session : [guide d'utilisation](USAGE.md).

## 8. Avant la mise en service

- [ ] Clé du coffre conservée hors du serveur, et relue pour vérifier la copie.
- [ ] Certificat reconnu par les navigateurs, sans avertissement.
- [ ] Pare-feu actif après un redémarrage du serveur.
- [ ] Cibles accessibles **seulement** depuis le bastion.
- [ ] [Sauvegarde](docs/procedures/backup.md) planifiée, et une [restauration](docs/procedures/restore.md) réussie.
- [ ] [Journal envoyé](docs/administration/logs.md#envoyer-le-journal-vers-un-collecteur) vers un autre serveur.
- [ ] [Limites connues](SECURITY.md#limites-connues) lues et acceptées.
- [ ] Audit de sécurité indépendant réalisé, ou risque accepté par écrit par la personne qui en répond.

## Désinstaller

```bash
systemctl disable --now bastion-portal bastion-gateway bastion-maj.timer bastion-verifs.timer bastion-version-telecharger.timer bastion-version-installer.path
rm /etc/systemd/system/bastion-{gateway,portal,maj,verifs,version-telecharger,version-installer}.service
rm /etc/systemd/system/bastion-{maj,verifs,version-telecharger}.timer /etc/systemd/system/bastion-version-installer.path
rm -r /etc/systemd/system/bastion-{gateway,portal}.service.d 2>/dev/null
systemctl daemon-reload
```

Restent en place les données (`/var/lib/bastion`), les secrets (`/etc/bastion`), l'application (`/opt/bastion`)
et les sauvegardes (`/var/backups/bastion`). Les supprimer est **définitif** : ne le faire qu'une fois certain de
ne plus avoir besoin du journal ni des enregistrements.
