# Installer Vigilium

Première installation sur un serveur Ubuntu neuf, en copiant et collant quelques blocs. Pour un serveur où Vigilium
tourne déjà, suivre [la mise à jour](docs/procedures/upgrade.md).

> [!IMPORTANT]
> Logiciel en développement, fourni sans garantie. Un audit de sécurité indépendant est recommandé avant un
> usage en production. Commencer par une machine virtuelle d'essai.

## Avant de commencer

- [ ] Un serveur ou une machine virtuelle **réservé à Vigilium** : processeur x86-64, 2 Gio de mémoire, 20 Gio de disque.
- [ ] **Ubuntu Server 24.04 ou 26.04, installé sur le disque.** Pas la session « Essayer Ubuntu » du support
  d'installation : elle efface tout au redémarrage.
- [ ] Un accès à Internet depuis ce serveur : HTTP et HTTPS (TCP 80 et 443), heure (UDP 123 et TCP 4460).
- [ ] L'accès `root`, à l'écran du serveur ou en SSH.
- [ ] Le nom que portera le bastion, par exemple `bastion.exemple.lan`, et de quoi créer trois enregistrements dans le DNS.
- [ ] Facultatif : l'adresse du serveur DNS interne et celle du serveur de temps interne, souvent le contrôleur de domaine.

> [!WARNING]
> L'installation **ne pose aucun pare-feu**. Protéger ce serveur revient à son administrateur : voir
> [Réseaux et pare-feu](#réseaux-et-pare-feu).

**Comment copier un bloc.** Passer la souris sur le bloc : un bouton de copie apparaît en haut à droite. Coller tout
le bloc dans le terminal du serveur, puis appuyer sur Entrée. Il n'y a **rien à remplacer** dans les blocs. Attendre le
résultat avant de passer au suivant.

Si l'invite du terminal ne commence pas par `root@`, passer d'abord en root :

```bash
sudo -i
```

## 1. Télécharger et contrôler

Ce bloc met le serveur à l'heure s'il en est loin, télécharge la dernière version dans `/root/vigilium`, puis vérifie sa signature
et son empreinte. Il n'installe rien.

```bash
(
set -eu
arret() { printf '\nARRÊT : %s\n' "$1"; exit 1; }
DEPOT=https://github.com/vigilium-project/Vigilium
CLE='vigilium-release namespaces="vigilium-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEHKwk9y2aQkHNucw5hVPbZWG7Koz2smvLjVB3XUx+bl'

[ "$(id -u)" = 0 ] || arret "taper d'abord : sudo -i"
if [ -z "$(command -v curl)" ]; then
  apt-get -o Acquire::Check-Date=false update </dev/null || true
  apt-get install -y curl </dev/null || arret "curl est impossible à installer"
fi

heure_de() { curl -sI --max-time 30 "$1" | tr -d '\r' | sed -n 's/^[Dd]ate: //p' | tail -n 1; }
HEURE=$(heure_de "$DEPOT")
if [ -z "$HEURE" ]; then
  HEURE=$(heure_de http://archive.ubuntu.com/ubuntu/)
  [ -z "$HEURE" ] || date -s "$HEURE"
  HEURE=$(heure_de "$DEPOT")
fi
[ -n "$HEURE" ] || arret "GitHub ne répond pas : voir « Si un bloc s'arrête »"
ECART=$(( $(date -d "$HEURE" +%s) - $(date +%s) ))
if [ "${ECART#-}" -gt 30 ]; then
  echo "L'horloge du serveur est fausse de ${ECART#-} secondes : correction."
  date -s "$HEURE"
fi

VERSION=$(curl -fsSL -o /dev/null -w '%{url_effective}' "$DEPOT/releases/latest")
VERSION=${VERSION##*/}
ARCHIVE=vigilium-$VERSION-linux-amd64.tar.gz
echo "Dernière version : $VERSION"
mkdir -p /root/vigilium
cd /root/vigilium
rm -rf derniere vigilium-v* SHA256SUMS SHA256SUMS.sig
for FICHIER in "$ARCHIVE" SHA256SUMS SHA256SUMS.sig; do
  curl -fL --progress-bar -o "$FICHIER" "$DEPOT/releases/download/$VERSION/$FICHIER" || arret "téléchargement de $FICHIER impossible"
done

echo "$CLE" > signataires-verifies
ssh-keygen -Y verify -f signataires-verifies -I vigilium-release -n vigilium-release -s SHA256SUMS.sig < SHA256SUMS || arret "SIGNATURE REFUSÉE. Ne pas installer"
sha256sum -c SHA256SUMS || arret "ARCHIVE ABÎMÉE. Ne pas installer"
tar xzf "$ARCHIVE" --no-same-owner
mv signataires-verifies "vigilium-$VERSION/"
ln -s "vigilium-$VERSION" derniere
printf '\nRÉUSSI : Vigilium %s est authentique, prêt à installer.\n' "$VERSION"
)
```

**Résultat attendu**, en dernière ligne : `RÉUSSI : Vigilium v… est authentique, prêt à installer.` Avec `ARRÊT`, ne pas
continuer : voir [Si un bloc s'arrête](#si-un-bloc-sarrête).

La ligne `CLE` est la clé publique qui signe les versions, d'empreinte
`SHA256:GQZDCbF/6KiK9bpx5DfcLaJH5kAw6Kfj3CsaqyFYoew`. Pour ne pas dépendre de GitHub seul, comparer cette empreinte
avec celle obtenue par un autre moyen.

## 2. Installer

```bash
bash /root/vigilium/derniere/deploy/scripts/installer.sh
```

Le script pose ses questions au début, puis travaille seul jusqu'au nom du premier administrateur. **Entrée garde la
valeur proposée** entre crochets.

| Question | Quoi répondre |
| --- | --- |
| Nom du bastion | Le nom que les utilisateurs taperont dans leur navigateur, par exemple `bastion.exemple.lan`. Il peut être créé dans le DNS après l'installation. Une adresse IP est acceptée, mais les consoles web et les clés FIDO2 seront indisponibles |
| Adresse du serveur DNS interne | Celle du serveur qui connaît le nom des équipements, ou rien |
| Domaine interne que ce serveur connaît | Demandé seulement avec un serveur DNS. Garder la valeur proposée, tirée du nom du bastion. Indispensable pour un domaine en `.local` |
| Nom ou adresse du serveur de temps interne | Celui de l'entreprise, ou rien pour les serveurs publics |
| Pays | Son code ou son nom : il donne le fuseau horaire et, en dernier recours, les serveurs de temps publics du pays |
| Identifiant | Le nom de connexion du premier administrateur |

**Résultat attendu** : `VIGILIUM EST INSTALLÉ`, avec les enregistrements DNS à créer, les ports à ouvrir, l'adresse du portail et
le mot de passe provisoire. Laisser cette fenêtre ouverte pour l'étape 3.

Si le script s'arrête, il dit pourquoi. Corriger, puis relancer le même bloc : il reprend sans rien perdre.

## 3. Se connecter

1. Installer sur un téléphone une application de codes TOTP (Google Authenticator, Aegis, FreeOTP...).
2. Créer dans le DNS les trois enregistrements affichés : le nom du bastion, `console.` suivi de ce nom, et `*.console.` suivi
   de ce nom. Chaque équipement ouvert en console web a sa propre adresse (`c1.console.`, `c2.console.`...). Pour un
   simple essai depuis un PC Windows, coller plutôt la ligne `hosts` affichée.
3. Dans un navigateur, ouvrir l'adresse affichée. Le certificat créé par l'installation n'est pas connu du navigateur,
   qui affiche un avertissement. Comparer son empreinte SHA-256 à celle affichée à la fin de l'étape 2, puis accepter.
4. Saisir l'identifiant et le mot de passe provisoire, scanner le code avec le téléphone, puis choisir un mot de passe.
5. Page **Paramètres** : donner la plage réseau des équipements, par exemple `192.168.1.0/24`. **Tant qu'elle est vide, toutes
   les consoles web sont refusées.**

Ensuite : créer des [comptes nominatifs](docs/administration/users-and-roles.md) aux rôles séparés, puis une première cible
([guide d'utilisation](USAGE.md)). Réserver l'administrateur complet à l'installation et aux urgences.

Pour fermer le SSH aux mots de passe et installer seuls les correctifs d'Ubuntu, en option :
[durcir le serveur](docs/administration/maintenance.md#durcir-le-serveur).

## 4. Mettre la clé du coffre à l'abri

> [!CAUTION]
> Sans cette clé, tous les mots de passe de cibles et tous les enregistrements sont perdus, sauvegardes comprises. Avec
> elle et une sauvegarde, tout est lisible : la garder dans un gestionnaire de mots de passe, jamais dans un e-mail.

```bash
cat /etc/bastion/vault-key
```

Copier la ligne affichée **hors du serveur**, puis la relire pour vérifier la copie.

## 5. Vérifier

```bash
/opt/bastion/verifier-bastion.sh
/opt/bastion/bastion audit-verify
/opt/bastion/bastion version
```

**Résultat attendu** : `Rien à corriger.`, puis `journal intact` et le numéro de version. Une ligne « À SURVEILLER » pour la
sauvegarde est normale : c'est l'étape suivante. La page **Mise à jour** du portail reprend ces vérifications toutes les
15 minutes.

## 6. Sauvegarder chaque nuit

Coller le bloc de la page [Sauvegarder](docs/procedures/backup.md#chaque-nuit).

## Si un bloc s'arrête

| Message | Que faire |
| --- | --- |
| `GitHub ne répond pas` | Vérifier la connexion : `curl -I https://github.com`. Sans réponse, voir le réseau ou le pare-feu de l'entreprise |
| `is not valid yet` pendant `apt` | L'horloge du serveur retarde. Le bloc de l'étape 1 la corrige |
| `SIGNATURE REFUSÉE`, `ARCHIVE ABÎMÉE` | **Ne pas installer.** Recoller le bloc une fois. Si l'erreur revient, le signaler ([SECURITY.md](SECURITY.md#signaler-une-faille)) |
| `aucune heure reçue` | La cause suit : `DNS`, `NTS` (TCP 4460 bloqué), `écart de date` ou `UDP 123`. La faire corriger, ou [indiquer d'autres serveurs](docs/administration/maintenance.md#choisir-dautres-serveurs). Sans heure juste, **personne ne peut se connecter** |
| `ne répond pas aux questions DNS` | Adresse du serveur DNS interne fausse, ou UDP 53 bloqué. L'ancien réglage est gardé. Pour refaire l'essai : `/opt/bastion/regler-dns.sh` |
| `Port 443 : déjà pris` | Un autre programme, souvent un serveur web, occupe le port. Vigilium demande un serveur à lui seul |
| Le navigateur n'affiche rien | Le nom existe-t-il dans le DNS ? Le port TCP 443 est-il ouvert entre le poste et le serveur ? [Dépannage](docs/procedures/troubleshooting.md) |

## Ajuster ensuite

### Certificat reconnu par les navigateurs

Déposer dans `/root` le certificat au format PEM, chaîne complète, sous le nom `certificat.pem`, et sa clé privée sous le nom
`cle-privee.pem`. Il doit couvrir trois noms : celui du bastion, `console.` suivi de ce nom, et `*.console.` suivi de ce nom. Puis :

```bash
(
set -eu
openssl x509 -in /root/certificat.pem -noout -subject -enddate
[ "$(openssl x509 -in /root/certificat.pem -noout -pubkey)" = "$(openssl pkey -in /root/cle-privee.pem -pubout)" ]
install -m 0400 /root/certificat.pem /etc/bastion/tls/cert.pem
install -m 0400 /root/cle-privee.pem /etc/bastion/tls/key.pem
systemctl restart bastion-portal
shred -u /root/cle-privee.pem
echo "RÉUSSI : certificat installé."
) || echo "ARRÊT : certificat non installé. Le certificat et la clé vont-ils ensemble ?"
```

### Nom du bastion

Changer de nom, ou refaire le certificat auto-signé d'un serveur plus ancien pour qu'il couvre chaque console web :

```bash
/opt/bastion/changer-nom.sh
```

Le script demande le nom, puis de confirmer. Il garde l'ancien certificat, et remet tout en place si le portail ne répond pas.
Changer de nom rend inutilisables les clés FIDO2 déjà enregistrées : le code TOTP reste valable, et chacun enregistre sa
clé de nouveau.

### Réseaux et pare-feu

Vigilium n'installe et ne modifie **aucune règle de pare-feu**. À ouvrir, sur ce serveur ou sur le pare-feu du réseau, et rien d'autre :

| Sens | Flux |
| --- | --- |
| Vers le bastion | TCP 443 depuis les utilisateurs, TCP 22 depuis les administrateurs |
| Du bastion vers le réseau | TCP et UDP 53 (DNS), UDP 123 et TCP 4460 (heure) |
| Du bastion vers Internet | TCP 80 et 443 (correctifs Ubuntu, versions de Vigilium) |
| Du bastion vers les équipements | TCP 5900 (VNC), 22 (SSH), 443 (consoles web), ou les ports réglés sur leurs fiches |

Un modèle facultatif pour nftables est livré dans `/root/vigilium/derniere/deploy/bastion.nft`. Il est à adapter avant tout
chargement : son en-tête donne les commandes, avec un retour automatique. Ports particuliers, annuaire, envoi
d'e-mails : [réseau et pare-feu](docs/architecture/network.md). Tous les autres réglages : [CONFIGURATION.md](CONFIGURATION.md).

### DNS et heure

`/opt/bastion/regler-dns.sh` change le serveur DNS interne, `--retirer` revient à celui du réseau.
`/opt/bastion/regler-heure.sh` change les [serveurs de temps](docs/administration/maintenance.md#heure-du-serveur). Les deux
vérifient le nouveau réglage, et remettent l'ancien s'il ne fonctionne pas.

### Ce que le script a fait

| Étape | Résultat |
| --- | --- |
| DNS | Serveur interne, s'il est donné, dans `/etc/systemd/resolved.conf.d/vigilium.conf` |
| Paquets et heure | Fuseau du pays. `chrony` réglé sur le serveur interne ; sinon sur des [serveurs publics authentifiés](docs/administration/maintenance.md#heure-du-serveur) ; sinon sur ceux du pays, sans authentification, ce que le script signale. Serveur contrôlé par `verifier-bastion.sh --prerequis` |
| Programme | `/opt/bastion`, et des comptes système sans shell |
| Secrets | Dans `/etc/bastion`, réservé à root : clé du coffre (`bastion genkey`), certificat, clé de signature des versions |
| Services | `bastion-gateway` et `bastion-portal`, avec le nom du bastion dans `/etc/systemd/system/bastion-portal.service.d/installation.conf` |
| Administrateur | `bastion user-add`, puis `bastion full-admin-grant`. Ces commandes n'existent que sur le serveur : le portail ne peut jamais créer d'administrateur complet |
| Pare-feu | Rien |

Une clé du coffre ou un certificat déjà présents dans `/etc/bastion` sont gardés.

## Avant la mise en service

- [ ] Clé du coffre conservée hors du serveur, et relue pour vérifier la copie.
- [ ] Certificat reconnu par les navigateurs, sans avertissement.
- [ ] Serveur filtré par un pare-feu, encore actif après un redémarrage.
- [ ] Cibles accessibles **seulement** depuis le bastion.
- [ ] [Sauvegarde](docs/procedures/backup.md) planifiée, et une [restauration](docs/procedures/restore.md) réussie.
- [ ] [Journal envoyé](docs/administration/logs.md#envoyer-le-journal-vers-un-collecteur) vers un autre serveur.
- [ ] [Limites connues](SECURITY.md#limites-connues) lues et acceptées.
- [ ] Audit de sécurité indépendant réalisé, ou risque accepté par écrit par la personne qui en répond.

## Depuis le code source (développement)

Sur une machine de travail avec Go, à la racine du dépôt. Copier ensuite le dossier sur le serveur et y lancer
`deploy/scripts/installer.sh`. Le binaire annonce la version « dev » et n'a pas de signature contrôlée.

```bash
GOTOOLCHAIN=go1.27.5 CGO_ENABLED=0 go build -trimpath -o bastion ./cmd/bastion
```

## Désinstaller

Arrête Vigilium et retire ses services :

```bash
systemctl disable --now bastion-portal bastion-gateway bastion-maj.timer bastion-verifs.timer bastion-version-telecharger.timer bastion-version-installer.path
rm -rf /etc/systemd/system/bastion-{gateway,portal,maj,verifs,version-telecharger,version-installer}.service
rm -rf /etc/systemd/system/bastion-{maj,verifs,version-telecharger}.timer /etc/systemd/system/bastion-version-installer.path
rm -rf /etc/systemd/system/bastion-{gateway,portal}.service.d
systemctl daemon-reload
```

Restent en place les données (`/var/lib/bastion`), les secrets (`/etc/bastion`), l'application (`/opt/bastion`), les réglages de
l'heure et du DNS, et les sauvegardes (`/var/backups`). Supprimer les données ou les secrets est **définitif** : ne le faire
qu'une fois certain de ne plus avoir besoin du journal ni des enregistrements.
