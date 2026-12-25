# Entretien courant

## Calendrier conseillé

| Fréquence | Action |
| --- | --- |
| Chaque jour | Regarder le bandeau et les [vérifications](#vérifications-automatiques) de la page **Mise à jour**. Regarder le tableau de bord : événements à surveiller, journal intact. Vérifier que la sauvegarde a réussi |
| Chaque semaine | Appliquer les correctifs Ubuntu en attente, visibles dans **Supervision** |
| Chaque mois | Contrôler espace disque et certificats ; lire les nouvelles versions de Vigilium ; tester une sauvegarde |
| Chaque trimestre | [Revue des droits](users-and-roles.md#revue-des-droits) ; restauration complète sur une machine d'essai |
| À chaque départ | Désactiver le compte dans le bastion, en plus de l'annuaire |

## Vérifications automatiques

Toutes les 15 minutes, `bastion-verifs.timer` contrôle le serveur, sans rien modifier. La page **Mise à jour**,
réservée à l'administrateur complet, affiche le résultat et quoi faire. Un point « à corriger » sur le serveur
apparaît aussi dans le bandeau en haut du portail.

| Point | À corriger | À surveiller |
| --- | --- | --- |
| Système, dépendances | Système jamais essayé, paquet absent ou trop ancien | Redémarrage en attente |
| Heure du serveur | Horloge non synchronisée | Aucun service de temps actif ; un seul serveur, sans authentification |
| Services | Passerelle ou portail arrêté, ou absent du démarrage ; tâche en échec | |
| Espace disque | Moins de 512 Mio | Moins de 2 Gio |
| Secrets du serveur | Clé du coffre ou du certificat lisible par un autre compte que root | |
| Sauvegarde | La dernière a plus de 48 h | Aucune dans le dossier attendu |
| Pare-feu | nftables a refusé les règles | nftables absent du démarrage |
| Clé des versions, recherche sur GitHub | | Liste des signataires invalide ; recherche en échec |
| Passerelle, journal d'audit | Pas de réponse ; chaîne rompue | |
| Certificat du portail | Expiré, ou un nom du bastion y manque | Expire dans moins de 30 jours |
| Correctifs Ubuntu | | Correctif de sécurité en attente, décompte arrêté |
| Serveur de courriel | Un compte n'a que le code e-mail comme 2e facteur, mais l'envoi n'est pas configuré | |

La même liste à la demande, avec un code de sortie 1 s'il y a un défaut :

```bash
sudo /opt/bastion/verifier-bastion.sh
```

Si les sauvegardes sont ailleurs que dans `/var/backups/vigilium-quotidien`, l'indiquer à `bastion-verifs` par
`systemctl edit` ([BASTION_SAUVEGARDES](../../CONFIGURATION.md#vérifications-bastion-verifs)). Ces contrôles
disent que le bastion peut fonctionner. Ils ne remplacent ni une supervision extérieure, qui seule voit un serveur
éteint, ni un audit de sécurité.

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

Si la mise à jour ne joint plus les dépôts, rafraîchir le jeu `depots_apt` du pare-feu : leurs adresses changent.

## Certificat du portail

systemd remet une copie du certificat au portail **à son démarrage** : après un renouvellement, il faut redémarrer
le portail. Les sessions en cours passent par lui et seront coupées.

```bash
sudo install -m 0400 nouveau-certificat.pem /etc/bastion/tls/cert.pem
sudo install -m 0400 nouvelle-cle.pem       /etc/bastion/tls/key.pem
sudo systemctl restart bastion-portal
```

Le portail prévient 21 jours avant l'expiration. Ne pas oublier le nom `console.<bastion>` dans la demande de
certificat.

## Certificat ou clé d'une cible

Un équipement réinstallé présente une nouvelle empreinte : le bastion **refuse** alors la connexion. S'assurer
d'abord, auprès de la personne qui l'administre, que le changement est voulu.

- **Console web** : fiche de la cible, *Inspecter le certificat*, comparer l'empreinte, *Épingler*, puis retirer
  l'ancienne.
- **SSH** : supprimer la cible et la recréer ; la nouvelle clé sera épinglée à la première connexion. L'historique
  du journal est conservé.

## Mot de passe d'une cible

**À la main**, pour tout type de cible : le changer sur la cible, puis sur sa fiche dans le portail.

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

## Espace disque

La page **Supervision** montre l'espace occupé et libre. Pour en gagner : réduire `BASTION_REC_KEEP_DAYS`, ou
agrandir le disque. Ne pas supprimer de fichiers à la main dans `recordings`.

## Reprise après la perte d'accès

Depuis la console du serveur :

| Situation | Commande |
| --- | --- |
| Trop d'essais | `sudo /opt/bastion/bastion user-unlock LOGIN` |
| Mot de passe ou TOTP perdu | `sudo /opt/bastion/bastion user-reset LOGIN` |
| Plus aucun administrateur complet | `sudo /opt/bastion/bastion full-admin-grant LOGIN` |
