# Configuration de Vigilium

Vigilium se règle à deux endroits :

- **les services**, par des variables d'environnement dans systemd : nom, certificat, réseaux, conservation ;
- **le portail**, pour tout le reste : utilisateurs, cibles, droits, plages horaires, envoi des e-mails, plage des
  équipements et fond de la page de connexion.

## Modifier un réglage

Ne pas modifier les unités livrées : passer par une surcharge, conservée lors des mises à jour.

```bash
sudo systemctl edit bastion-portal      # ou bastion-gateway
```

```ini
[Service]
Environment=BASTION_HOST=bastion.exemple.lan
```

```bash
sudo systemctl restart bastion-portal
systemctl show -p Environment bastion-portal      # valeurs réellement appliquées
```

Redémarrer l'un ou l'autre service **coupe les sessions en cours**. Redémarrer la passerelle redémarre aussi le
portail.

> [!WARNING]
> Ne jamais mettre un mot de passe ou une clé dans une variable : elle est lisible par `systemctl show`. Les
> secrets se déposent dans des fichiers réservés à root, remis au service par `LoadCredential`.

## Portail (`bastion-portal`)

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `BASTION_HOST` | aucun, **obligatoire** | Nom DNS du portail. Toute requête à un autre nom est refusée |
| `BASTION_LISTEN` | `:443` | Adresse et port d'écoute |
| `BASTION_CERT`, `BASTION_CERT_KEY` | remis par systemd | Certificat TLS et sa clé. Après un renouvellement, [redémarrer le portail](docs/administration/maintenance.md#certificat-du-portail) |
| `BASTION_CERT_ALERT_DAYS` | `21` | Jours avant expiration où l'alerte est inscrite au journal |
| `BASTION_LDAP_CONFIG` | vide | Fichier des annuaires. Vide : comptes locaux seulement |
| `BASTION_WEBAUTHN_RPID` | `BASTION_HOST` | Domaine des clés FIDO2 |
| `BASTION_WEBAUTHN_ORIGINS` | `https://` + `BASTION_HOST` | Origines acceptées, séparées par des virgules. À régler si le port n'est pas 443 |
| `BASTION_ETAT` | `/var/lib/bastion/etat.json` | Version installée, écrite par la mise à jour |
| `BASTION_MAJ_SYSTEME` | `/var/lib/bastion/maj-systeme.json` | Correctifs Ubuntu en attente, écrits par le minuteur |
| `BASTION_VERIFS` | `/run/bastion-verifs/etat.json` | Résultat des [vérifications](docs/administration/monitoring.md#vérifications-automatiques) du serveur |

Changer `BASTION_WEBAUTHN_RPID` rend inutilisables les clés FIDO2 déjà inscrites. Si `BASTION_HOST` est une
adresse IP, les clés FIDO2 sont désactivées : la norme exige un nom. Le TOTP continue de fonctionner.

## Passerelle (`bastion-gateway`)

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `BASTION_RESEAUX` | vide | Ancien réglage de la [plage des équipements](#plage-des-équipements). Ne vaut que tant que rien n'est enregistré dans le portail |
| `BASTION_REC_KEEP_DAYS` | `30` | Jours de conservation des enregistrements ; `0` pour tout garder |
| `BASTION_REC_WARN_FREE` | `2048` | Alerte quand l'espace libre passe sous ce seuil, en Mio |
| `BASTION_REC_MIN_FREE` | `512` | Sous ce seuil, en Mio, une session à enregistrer est refusée |
| `BASTION_RECORDINGS` | `/var/lib/bastion/recordings` | Dossier des enregistrements |
| `BASTION_FT_CAP` | `100` | Taille maximale d'un fichier transféré, en Mio. `0` coupe tout transfert, en VNC et en SSH. Le droit reste à donner dans chaque autorisation, et le dossier autorisé se règle sur la fiche de la cible |
| `BASTION_FT_QUOTA` | `2048` | Espace total des transferts, en Mio |
| `BASTION_FT_DIR` | `/var/lib/bastion/transfert` | Dossier de passage des transferts, vidé après chacun et au démarrage |
| `BASTION_KEY_FILE` | remis par systemd | Clé du coffre |
| `BASTION_MAJ_DEMANDE` | `/run/bastion-maj/demande.json` | Demande de mise à jour transmise au service d'installation |

### Plafonds des consoles web

Ils sont comptés à part des sessions VNC et SSH. Une requête en trop attend 10 secondes qu'une place se libère, puis reçoit un message
clair. Le dépassement est inscrit au journal une fois par minute et par console. Rien de ce qui est en cours n'est coupé. `0` ou une valeur absente donne le
défaut.

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `BASTION_WEB_CONSOLES_PAR_PERSONNE` | `5` | Consoles web ouvertes par personne |
| `BASTION_WEB_CONSOLES` | `50` | Consoles web ouvertes au total |
| `BASTION_WEB_REQUETES_PAR_CONSOLE` | `20` | Requêtes à la fois par console, connexions continues comprises |
| `BASTION_WEB_CONTINUES_PAR_CONSOLE` | `4` | Connexions continues (écran, terminal) par console |
| `BASTION_WEB_REQUETES` | `200` | Requêtes à la fois, toutes consoles confondues |
| `BASTION_WEB_DELAI_REPONSE` | `30` | Secondes laissées à l'équipement pour commencer à répondre. Une réponse commencée n'est pas coupée |

### Plage des équipements

Elle limite les adresses que les consoles **web** peuvent atteindre, qu'un compte leur soit relié ou non, et les postes VNC sans mot
de passe dès qu'elle est réglée. Elle se règle dans le portail, page **Paramètres**, par un
administrateur complet, avec un nouveau code à chaque changement. **Vide, toutes les consoles web sont refusées.** Indiquer les
seuls réseaux d'administration, par exemple `192.168.1.0/24`. Une plage plus large que `/8` est refusée.

Dès qu'une plage est enregistrée dans le portail, `BASTION_RESEAUX` n'est plus lu. Un serveur mis à jour garde donc son
réglage jusque-là. Pour cette variable, séparer les réseaux par des virgules, **sans espace** : systemd couperait la valeur au
premier.

## Vérifications (`bastion-verifs`)

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `BASTION_SAUVEGARDES` | `/var/backups/vigilium-quotidien` | Dossier où chercher la dernière sauvegarde, fichiers `bastion-*.db` |

## Variables communes

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `BASTION_MAJ_WEB` | vide (désactivée) | `1` : [mise à jour depuis le portail](docs/procedures/upgrade.md#7-mettre-à-jour-depuis-le-portail-facultatif), avec d'autres étapes à suivre |
| `BASTION_MAJ_DISPONIBLE` | `/var/lib/vigilium-maj/depot/disponible.json` | Version prête à installer |
| `BASTION_MAJ_RESULTAT` | `/var/lib/vigilium-maj/resultat.json` | Résultat de la dernière installation demandée |
| `BASTION_ROTATION` | vide (désactivée) | `1` : permet de changer le mot de passe d'une [cible SSH](docs/administration/maintenance.md#mot-de-passe-dune-cible) depuis sa fiche |
| `BASTION_DATA` | `/var/lib/bastion` | Dossier des données |
| `BASTION_SOCKET` | `/run/bastion/gateway.sock` | Socket entre portail et passerelle |

Ces valeurs doivent être identiques dans les deux services. Pour `BASTION_ROTATION` et
`BASTION_MAJ_WEB`, la passerelle décide ; le portail ne fait qu'afficher le formulaire. Les chemins `BASTION_MAJ_*`
sont fixes dans les scripts : ne pas les changer sur un serveur.

`BASTION_DEV_LOOPBACK`,
`BASTION_RACINE_ESSAI` et `BASTION_DELAI_ESSAI` servent aux essais : **jamais sur un vrai serveur**.
`BASTION_DEV_LOOPBACK` lève l'interdiction de joindre le serveur lui-même.

## Annuaire Active Directory ou LDAP

Facultatif. L'annuaire vérifie le mot de passe, rien d'autre : le compte est créé dans le bastion, ses droits y
sont donnés, et le second facteur du bastion reste exigé. LDAPS est obligatoire.

1. Créer dans l'annuaire un compte de service en **lecture seule**.
2. Déposer trois fichiers, propriété de root, en `0400` :

   | Fichier | Contenu |
   | --- | --- |
   | `/etc/bastion/ldap/annuaires.json` | Configuration ci-dessous, sans secret |
   | `/etc/bastion/ldap/service` | Mot de passe du compte de service |
   | `/etc/bastion/ldap/ca.pem` | Autorité qui a signé le certificat de l'annuaire |

   ```json
   [
     {
       "nom": "entreprise",
       "url": "ldaps://annuaire.exemple.lan:636",
       "base_dn": "DC=exemple,DC=lan",
       "profil": "ad",
       "service_dn": "CN=svc-vigilium,OU=Services,DC=exemple,DC=lan",
       "service_mdp_fichier": "/run/credentials/bastion-portal.service/ldap-mdp",
       "ca_fichier": "/run/credentials/bastion-portal.service/ldap-ca"
     }
   ]
   ```

3. Remettre ces fichiers au portail, par `systemctl edit bastion-portal` :

   ```ini
   [Service]
   LoadCredential=ldap-config:/etc/bastion/ldap/annuaires.json
   LoadCredential=ldap-mdp:/etc/bastion/ldap/service
   LoadCredential=ldap-ca:/etc/bastion/ldap/ca.pem
   Environment=BASTION_LDAP_CONFIG=%d/ldap-config
   ```

4. Ouvrir le port 636 vers l'annuaire dans le pare-feu, puis redémarrer le portail.
5. Sur la fiche de chaque utilisateur concerné, choisir l'annuaire dans **Source d'authentification**.

| Champ | Valeur |
| --- | --- |
| `nom` | Nom affiché dans le portail. « local » est réservé |
| `profil` | `ad` : connexion par `sAMAccountName`. `posix` : par `uid` (OpenLDAP, FreeIPA) |
| `ca_fichier` | Vide : autorités reconnues par le système |

Un fichier absent désactive l'annuaire ; un fichier invalide empêche le portail de démarrer. Garder toujours un
administrateur complet **local** : si l'annuaire tombe, ses comptes ne peuvent plus se connecter.

## Envoi des e-mails (SMTP)

Facultatif. Sert aux codes par e-mail et à l'avis envoyé à l'ancienne adresse quand celle d'un compte change. Se règle
dans **Réglages SMTP**, page réservée à l'administrateur complet. Enregistrer demande un nouveau code.

| Champ | Valeur |
| --- | --- |
| Serveur, port | Nom du serveur, tel qu'il figure dans son certificat. 587 en STARTTLS, 465 en TLS direct |
| Sécurité | STARTTLS ou TLS direct. Un serveur sans chiffrement est refusé |
| Adresse d'expéditeur | Adresse que ce serveur accepte |
| Identifiant, mot de passe | Facultatifs. Le mot de passe est chiffré par le coffre et jamais réaffiché |

1. Ouvrir le port vers ce serveur dans le pare-feu : ligne en commentaire dans `deploy/bastion.nft`.
2. Si son certificat vient d'une autorité interne, l'ajouter au système (`/usr/local/share/ca-certificates/`, puis
   `update-ca-certificates`) et redémarrer la passerelle.
3. Enregistrer, puis *Tester l'envoi* : le message part à l'adresse de votre propre compte, même si l'envoi n'est pas encore
   activé, et la cause d'un échec s'affiche.
4. Activer l'envoi, puis essayer avec un compte sans privilège avant d'y passer d'autres comptes.

Le mot de passe est lié au serveur, au port, à la sécurité et à l'identifiant : changer l'un d'eux oblige à le ressaisir.

Envois limités à un par minute et cinq par heure, par personne et par usage. Garder un administrateur complet **en
TOTP** : si la messagerie tombe, les comptes en e-mail seul ne se connectent plus.

## Coffre TeamPass

Facultatif, page **Paramètres**, réservé à l'administrateur complet. Demande **TeamPass 3** et son API. Le bastion lit seulement :
il n'écrit rien dans TeamPass.

**Dans TeamPass** (menus de la [documentation officielle](https://documentation.teampass.net/api/api-basic.md)) :

1. Activer l'API et créer une clé d'API réservée au bastion.
2. Créer un compte réservé au bastion, **non administrateur**, en **lecture seule** sur les seuls dossiers des équipements. TeamPass
   refuse les fiches à un compte administrateur.
3. Autoriser ce compte à se servir de l'API : ce n'est pas le cas par défaut.

**Dans le bastion** :

| Champ | Valeur |
| --- | --- |
| Adresse | `https://` et le nom ou l'adresse de TeamPass. HTTP est refusé |
| Réseau | Le plus étroit possible. Obligatoire avec un nom DNS. Le serveur du bastion lui-même est refusé |
| Empreinte | *Lire le certificat*, puis comparer avec celle du serveur TeamPass. À refaire à chaque renouvellement du certificat |
| Compte, mot de passe, clé d'API | Ceux créés plus haut. Chiffrés, jamais réaffichés. Changer l'adresse, le réseau, l'empreinte ou le compte oblige à les ressaisir |

Changer l'**adresse** rend nuls les liens déjà faits : dans un autre TeamPass, le même numéro de fiche désigne un autre mot de passe.
La page dit combien d'équipements sont à relier de nouveau ; leur accès est refusé d'ici là. Un essai de restauration les signale aussi.

*Lancer l'essai* interroge vraiment TeamPass ; *Lire la fiche* montre le nom et l'identifiant d'une fiche, avec un nouveau code. Relier ensuite chaque équipement :
[mots de passe tenus par TeamPass](docs/administration/maintenance.md#mots-de-passe-tenus-par-teampass).

Le bastion interroge TeamPass une demande à la fois. S'il refuse le compte, le bastion attend une minute avant tout nouvel essai,
pour ne pas le faire verrouiller.

## Rôles et permissions

Ils se règlent dans le portail. Rôles fournis, niveaux et cumuls refusés :
[utilisateurs et rôles](docs/administration/users-and-roles.md).

## Journalisation

| Réglage | Où |
| --- | --- |
| Journal d'audit | Toujours actif, non désactivable |
| Envoi vers un collecteur distant | rsyslog : [journaux](docs/administration/logs.md#envoyer-le-journal-vers-un-collecteur) |
| Enregistrement d'une session | Par autorisation, dans le portail |
| Durée de conservation des enregistrements | `BASTION_REC_KEEP_DAYS` |
| Durée de conservation du journal système | `journald.conf` d'Ubuntu |

## Limites fixes

Elles sont dans le code et ne se règlent pas : 10 minutes d'inactivité et 10 heures au plus pour une session du
portail, 14 caractères au moins par mot de passe, 5 sessions ouvertes par personne et 50 en tout, 60 minutes par
déblocage exceptionnel, TLS 1.3 au minimum sur le portail.
