# Entretien courant

## Calendrier conseillé

| Fréquence | Action |
| --- | --- |
| Chaque jour | Regarder le bandeau et les [vérifications](monitoring.md#vérifications-automatiques) de la page **Mise à jour**. Ouvrir le [centre d'alertes](monitoring.md#centre-dalertes) et vérifier que la chaîne du journal est intacte. Vérifier que la sauvegarde a réussi |
| Chaque semaine | Appliquer les correctifs Ubuntu en attente, visibles dans **Santé du bastion** |
| Chaque mois | Contrôler [espace disque](monitoring.md#espace-disque) et certificats ; lire les nouvelles versions de Vigilium ; tester une sauvegarde |
| Chaque trimestre | [Revue des droits](users-and-roles.md#revue-des-droits) ; restauration complète sur une machine d'essai |
| À chaque départ | Désactiver le compte dans le bastion, en plus de l'annuaire |

## Vérifications automatiques

Points contrôlés toutes les 15 minutes, seuils et commandes : [surveiller Vigilium](monitoring.md#vérifications-automatiques).

## Heure du serveur

Un code TOTP n'est valable que quelques dizaines de secondes. Si le serveur dérive, tous les codes sont refusés et
personne n'entre, administrateur compris. L'heure sert aussi aux plages horaires et au journal.

Réglage conseillé : **plusieurs serveurs publics authentifiés**.

```bash
sudo apt install chrony                         # déjà présent sous Ubuntu 26.04
sudo /opt/bastion/regler-heure.sh --public
```

Le bastion interroge alors `1.ntp.ubuntu.com` à `4.ntp.ubuntu.com`, les compare et écarte celui qui se trompe. L'heure
est authentifiée (NTS) : personne sur le trajet ne peut la fausser. Le script attend une réponse avant de confirmer.
Sans réponse, il remet l'ancien réglage. Vérifier ensuite :

```bash
sudo chronyc -N authdata                       # 1 à 4.ntp.ubuntu.com : Mode NTS, KeyID différent de 0
sudo /opt/bastion/verifier-bastion.sh          # Heure du serveur : synchronisée
```

À laisser sortir, dans le pare-feu du bastion comme dans celui de l'entreprise :

| Flux | Usage | Dans `deploy/bastion.nft` |
| --- | --- | --- |
| TCP 4460 | Négociation NTS | Ouvert au seul compte `_chrony` |
| UDP 123 | Heure | Ouvert |
| TCP et UDP 53 | Noms des serveurs | Ouvert |

Limites à connaître :

- Sous Ubuntu 24.04, `/etc/chrony/chrony.conf` déclare aussi des serveurs sans NTS. chrony les ignore tant qu'aucun
  serveur authentifié ne répond. Pour ne plus les interroger, mettre leurs lignes `pool` en commentaire.
- Les quatre serveurs ont le même exploitant, Canonical. Pour ne pas en dépendre, ajouter un autre serveur NTS dans un
  fichier à part, `/etc/chrony/sources.d/complement.sources`, avec une ligne `server NOM iburst nts`.
- Si la date du serveur est très fausse, les certificats sont refusés et NTS échoue. La corriger d'abord à la main :
  `sudo date -s "AAAA-MM-JJ HH:MM:SS"`.

### Choisir d'autres serveurs

```bash
sudo /opt/bastion/regler-heure.sh ntp1.exemple.org ntp2.exemple.org ntp3.exemple.org
```

Ils sont interrogés en NTP simple, **sans authentification** : qui contrôle le trajet peut fausser l'heure. En donner
au moins trois, pour que chrony puisse écarter celui qui se trompe. Sous Ubuntu 24.04, ils s'ajoutent à ceux de
`chrony.conf`. `--public` revient au réglage conseillé.

### Ce que le script change

| Service | Fichier |
| --- | --- |
| `chrony` | `/etc/chrony/sources.d/vigilium.sources`. Avec d'autres serveurs, la liste d'Ubuntu 26.04 (`ubuntu-ntp-pools.sources`) reçoit le suffixe `.origine` : tant que ses serveurs NTS sont déclarés sans répondre, chrony ignore les autres |
| `systemd-timesyncd` | `/etc/systemd/timesyncd.conf.d/vigilium.conf`. Service d'origine d'Ubuntu 24.04 : un seul serveur à la fois, sans authentification. `--public` le refuse et demande chrony |

Le réglage se fait seulement sur le serveur, jamais depuis le portail : changer l'heure permettrait de rejouer
d'anciens codes. Le téléphone doit être à l'heure lui aussi : y activer l'heure automatique.

Références : [Ubuntu, chrony](https://documentation.ubuntu.com/server/how-to/networking/chrony-client/),
[chrony.conf, authselectmode](https://manpages.ubuntu.com/manpages/resolute/en/man5/chrony.conf.5.html).

## Correctifs du système

Le bastion **compte** les correctifs Ubuntu, il ne les installe pas. Prévenir les utilisateurs : un redémarrage
coupe les sessions.

```bash
sudo apt update && sudo apt full-upgrade
[ -e /var/run/reboot-required ] && sudo reboot
```

Le pare-feu ne laisse sortir vers les dépôts que le compte `_apt`, celui avec lequel apt télécharge.

## Durcir le serveur

Facultatif. Le script propose trois réglages, un par un, et n'écrit que des fichiers à lui :

```bash
/opt/bastion/durcir-serveur.sh
```

| Réglage | Effet |
| --- | --- |
| SSH par clé seulement | Plus de mot de passe en SSH, ni pour root. **Annulé de lui-même** s'il n'est pas confirmé depuis une deuxième connexion. Refusé tant qu'aucune clé n'est en place |
| Correctifs de sécurité automatiques | Ceux d'Ubuntu seulement, **sans redémarrage**. Une version de Vigilium reste installée à la main |
| Noyau | Réglages du guide Linux de l'ANSSI sans effet sur le fonctionnement |

`--voir` montre l'état sans rien changer, `--annuler` retire tout. Aucun pare-feu n'est posé : voir le
[modèle à adapter](../architecture/network.md#pare-feu-du-serveur).

## Changer la clé du coffre

La clé du coffre ouvre tous les secrets chiffrés de la base. On peut la remplacer par une clé neuve, par exemple
après un doute sur une fuite : tous les secrets de la base (mots de passe des cibles, codes TOTP, mot de passe
SMTP, liens TeamPass, plage des équipements, validations de clés SSH) sont rescellés avec la nouvelle clé, même
contenu. À faire **passerelle arrêtée**.

```bash
sudo systemctl stop bastion-gateway bastion-portal
sudo /opt/bastion/bastion vault-rotate /etc/bastion/vault-key.neuve
```

La commande refuse d'agir si l'ancienne clé n'ouvre pas tous les secrets, prend d'abord une sauvegarde de la base
(lisible avec l'**ancienne** clé), écrit la clé neuve dans le fichier indiqué, puis rescelle la base dans une
transaction : un échec laisse la base intacte et l'ancienne clé valable. Installer ensuite la clé neuve et
redémarrer :

```bash
sudo install -m 0400 -o root -g root /etc/bastion/vault-key.neuve /etc/bastion/vault-key
sudo shred -u /etc/bastion/vault-key.neuve
sudo systemctl start bastion-gateway bastion-portal
```

**Garder l'ancienne clé hors ligne** tant que d'anciennes sauvegardes ou d'anciens enregistrements doivent rester
lisibles : la rotation ne rechiffre pas les enregistrements déjà écrits, qui restent liés à l'ancienne clé.
Toujours [essayer la restauration](../procedures/restore.md#essai-complet) d'une sauvegarde **avant** de se fier à
une clé neuve.

## Certificat du portail

systemd remet une copie du certificat au portail **à son démarrage** : après un renouvellement, il faut redémarrer
le portail. Les sessions en cours passent par lui et seront coupées.

```bash
sudo install -m 0400 nouveau-certificat.pem /etc/bastion/tls/cert.pem
sudo install -m 0400 nouvelle-cle.pem       /etc/bastion/tls/key.pem
sudo systemctl restart bastion-portal
```

Le portail prévient 21 jours avant l'expiration. Ne pas oublier `console.<bastion>` et `*.console.<bastion>` dans la demande
de certificat. Pour un certificat auto-signé, `/opt/bastion/changer-nom.sh` le refait.

## Certificat ou clé d'une cible

Un équipement réinstallé présente une nouvelle empreinte : le bastion **refuse** alors la connexion. S'assurer
d'abord, auprès de la personne qui l'administre, que le changement est voulu.

- **Console web** : fiche de la cible, *Inspecter le certificat*, comparer l'empreinte, *Épingler*, puis retirer
  l'ancienne.
- **SSH** : fiche de la cible, *Inspecter la clé*, comparer l'empreinte avec celle lue sur le serveur lui-même, puis
  *Remplacer la clé retenue par celle-ci*, avec un motif et un nouveau code. Le remplacement est inscrit au journal.

## Adresse d'une cible

Pour une cible SSH ou VNC qui a changé d'adresse : sa fiche, *Changer l'adresse*, avec un motif et un nouveau code. Il faut
pouvoir modifier les cibles et leurs identifiants. Dans le réseau autorisé actuel, le mot de passe enregistré est gardé et ne peut plus
partir que vers la nouvelle adresse. **Hors de ce réseau, il est à ressaisir.** Pour un mot de passe tenu par TeamPass : retirer le lien, changer l'adresse, relier de nouveau. En SSH, la clé d'hôte connue reste exigée. Pour une console web, modifier la fiche suffit.

## Anciens équipements SSH

Le bastion refuse les algorithmes qui reposent sur SHA-1. Un vieil équipement qui ne connaît rien d'autre affiche un message qui le dit. Le
mettre à jour ; à défaut, cocher *Anciens algorithmes SSH* sur sa fiche. Cette exception vaut pour lui seul, est inscrite au journal et
s'affiche dans la liste.

La fiche montre aussi le dernier échange de clés obtenu. « Hybride post-quantique » dépend de l'équipement : le bastion le propose
toujours en premier.

## Mot de passe d'une cible

**À la main**, pour tout type de cible : le changer sur la cible, puis sur sa fiche dans le portail.

**Par TeamPass** : voir [ci-dessous](#mots-de-passe-tenus-par-teampass).

**Par le bastion**, pour une cible SSH sous Linux. Fonction désactivée par défaut : poser `BASTION_ROTATION=1` dans
les [deux services](../../CONFIGURATION.md#variables-communes). Conditions :

- le compte est `root`, ou peut lancer `sudo -n chpasswd` sans mot de passe. Ce droit permet de changer **tous** les
  mots de passe de la machine, root compris : ne l'accorder qu'à un compte qui l'administre déjà ;

  ```text
  # /etc/sudoers.d/vigilium sur la cible (à éditer avec visudo -f)
  compte-bastion ALL=(root) NOPASSWD: /usr/sbin/chpasswd
  ```

- une session SSH a déjà été ouverte vers la cible : sa clé d'hôte est épinglée ;
- le compte ne sert qu'à cette cible.

Sur la fiche de la cible, *Rotation du mot de passe* : motif, nouveau code, puis valider. Il faut pouvoir
modifier les cibles et leurs identifiants. Le bastion tire un mot de passe de 24 caractères, le pose, se reconnecte
pour le vérifier, puis l'enregistre au coffre. Personne ne le voit.

| Résultat | Quoi faire |
| --- | --- |
| Mot de passe changé et vérifié | Rien |
| Échec, ancien secret valide | Lire la raison affichée : souvent `sudo` ou la politique de mots de passe de la cible |
| Sans réponse, ou état incertain | Relancer : le bastion garde les deux mots de passe et cherche lequel ouvre la cible |
| Toujours incertain | Changer le mot de passe sur la cible, puis le saisir sur sa fiche |

Essayer d'abord sur une machine de test, et garder un autre accès d'administration à la cible.

## Mots de passe tenus par TeamPass

Facultatif. Le mot de passe d'un équipement relié à une fiche TeamPass n'est plus dans le bastion : la passerelle le lit à chaque
connexion. Le changer dans TeamPass suffit. [Réglages](../../CONFIGURATION.md#coffre-teampass).

1. Sur la fiche de l'équipement, enregistrer d'abord l'identifiant, sauf pour un VNC à mot de passe seul.
2. *Mot de passe tenu par TeamPass* : donner le numéro de la fiche et un nouveau code. Il faut être administrateur complet.
3. Ouvrir une session d'essai.

L'identifiant de la fiche, s'il est rempli, doit être celui de l'équipement. Un compte partagé par plusieurs équipements est refusé :
les autres recevraient aussi ce mot de passe. Le mot de passe local est effacé. Pour revenir en arrière,
le saisir de nouveau sur la fiche de l'équipement.

> [!IMPORTANT]
> **TeamPass en panne, plus d'accès aux équipements reliés.** Il n'y a pas de copie de secours, volontairement. Ne jamais relier
> le serveur TeamPass lui-même, ni ce qu'il faut pour le réparer, et garder un accès de secours hors du bastion.

## Reprise après la perte d'accès

Depuis la console du serveur :

| Situation | Commande |
| --- | --- |
| Trop d'essais | `sudo /opt/bastion/bastion user-unlock LOGIN` |
| Mot de passe ou TOTP perdu | `sudo /opt/bastion/bastion user-reset LOGIN` |
| Plus aucun administrateur complet | `sudo /opt/bastion/bastion full-admin-grant LOGIN` |
