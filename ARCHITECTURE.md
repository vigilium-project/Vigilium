# Architecture de Vigilium

Ce document décrit le fonctionnement technique de Vigilium : composants, flux, authentification, sessions,
journal et dépendances. Compléments : [réseau et pare-feu](docs/architecture/network.md) et
[modèle de sécurité](docs/architecture/security.md).

## Vue d'ensemble

![Schéma d'architecture : utilisateurs, portail, passerelle, base, enregistrements et cibles](docs/images/architecture.png)

Vigilium est un seul binaire Go, lancé par deux services aux comptes système séparés. Le portail est exposé
aux utilisateurs. La passerelle détient la clé du coffre et n'ouvre aucun port réseau. Le navigateur ne parle
jamais directement à une cible.

## Composants

| Composant | Compte | Rôle | Secret détenu |
| --- | --- | --- | --- |
| `bastion-portal` | `bastion-portal` | Interface web HTTPS, connexion, administration, affichage. Relaie les sessions vers la passerelle | Clé privée du certificat TLS, et mot de passe du compte de service LDAP s'il y en a un |
| `bastion-gateway` | `bastion-gw` | Décide de l'accès, déchiffre l'identifiant, ouvre la connexion vers la cible, enregistre | **Clé du coffre** |
| `bastion-maj.timer` | `root` | Compte chaque jour les correctifs Ubuntu en attente, sans rien installer | Aucun |
| `bastion-verifs.timer` | `root`, sans capacité ni réseau | Contrôle toutes les 15 minutes l'heure, les services, les dépendances et la sauvegarde, sans rien modifier | Aucun |
| `bastion-version-telecharger` | `bastion-maj` | Facultatif : cherche une version sur GitHub, la télécharge et contrôle sa signature | Aucun |
| `bastion-version-installer` | `root` | Facultatif : installe la version demandée depuis le portail, par `mettre-a-jour.sh` | Aucun |

Le portail et la passerelle partagent la base SQLite et se parlent par une socket Unix
(`/run/bastion/gateway.sock`). Le portail **ne charge jamais la clé du coffre** : même compromis, il ne peut pas
déchiffrer un mot de passe de cible.

### Données sur le serveur

| Emplacement | Contenu |
| --- | --- |
| `/opt/bastion/` | Binaire et scripts d'exploitation |
| `/etc/bastion/` | Clé du coffre, certificat TLS, clés de confiance des mises à jour. Dossier réservé à root ; systemd remet à chaque service son seul secret |
| `/var/lib/bastion/bastion.db` | Base SQLite : comptes, droits, cibles, secrets chiffrés, journal |
| `/var/lib/bastion/recordings/` | Enregistrements chiffrés, dossier `0700` de la passerelle |
| `/var/backups/bastion/` | Sauvegardes faites par les mises à jour, réservées à root |

## Ouverture d'une session

```mermaid
sequenceDiagram
    actor U as Utilisateur
    participant P as Portail
    participant G as Passerelle
    participant C as Cible
    U->>P: Choisit une cible (motif, nouveau code si exigés)
    P->>P: Contrôle l'autorisation
    P-->>U: Ticket à usage unique, valable 15 s
    U->>P: Ouvre la session avec le ticket
    P->>G: Relais par la socket Unix
    G->>G: Consomme le ticket, revérifie tout, déchiffre l'identifiant
    G->>C: Connexion, dans les réseaux autorisés seulement
    G-->>U: Image ou terminal, enregistré si demandé
    loop Toutes les 3 secondes
        G->>G: Droit, plage horaire, durée et coupure demandée
    end
```

La passerelle ne fait pas confiance au contrôle du portail : elle refait le sien (`access.Check`), à
l'ouverture puis pendant toute la session. Un droit retiré coupe la session en quelques secondes.

Un accès accordé est scellé par la passerelle avec la clé du coffre : une ligne ajoutée ou modifiée par le portail dans la
base partagée ne vaut rien.

Limites : 50 sessions VNC et SSH à la fois, 5 par personne. Les consoles web ont les leurs, comptées à part
([réglages](CONFIGURATION.md#plafonds-des-consoles-web)).

### Selon le type de cible

| | VNC | SSH | Web |
| --- | --- | --- | --- |
| Identifiant | Envoyé par la passerelle | Envoyé par la passerelle | Saisi par l'utilisateur sur la page de l'équipement |
| Identité de la cible | Non vérifiée par le protocole | Clé d'hôte retenue à la première connexion, signalée tant qu'un administrateur ne l'a pas validée | Certificat épinglé par un administrateur (HTTPS) |
| Chiffrement vers la cible | Non, sauf l'échange du mot de passe | Oui | Oui en HTTPS, non en HTTP |
| Revérification | Toutes les 3 s | Toutes les 3 s | À chaque requête, et toutes les 3 s |
| Motif, nouveau code, durée, inactivité, coupure | Oui, code TOTP seulement | Oui, code TOTP seulement | Oui |
| Lecture seule, sans le droit « Clavier et souris » | Ni frappe ni souris | Aucune frappe | Consultations seulement (GET, HEAD) |
| Déblocage exceptionnel | Oui | Oui | Oui |
| Enregistrement | Écran | Terminal | **Relevé des requêtes, pas l'écran** ([limite connue](docs/architecture/security.md#6-limites-connues)) |
| Transfert de fichiers, si l'autorisation le permet | Oui, sur un poste UltraVNC | Oui, par SFTP | Non |
| Trace au journal | Ouverture et fermeture | Ouverture et fermeture | Ouverture, fermeture et chaque requête : méthode, chemin, code. Les actions sont inscrites avant de partir vers la cible |

Chaque console web est servie à une adresse à part, `cN.console.<nom du bastion>`, où N est le numéro de la cible. Le code
d'un équipement, parfois ancien ou vulnérable, s'exécute ainsi dans le navigateur sous une autre origine que le portail et
que les autres équipements. Si le DNS ou le certificat ne couvre pas ces adresses, toutes les consoles partagent
`console.<nom du bastion>`.

## Authentification

1. **Mot de passe**, vérifié localement (Argon2id : 64 Mio, 3 passes, 2 fils) ou par un annuaire Active
   Directory ou LDAP, toujours en LDAPS.
2. **Second facteur, toujours exigé** : code TOTP, code reçu par e-mail ou clé FIDO2. L'administrateur fixe pour chaque
   compte le TOTP, l'e-mail ou les deux au choix ; la clé FIDO2 s'ajoute au TOTP, qui reste le secours. Un code e-mail
   vaut 10 minutes, sert une seule fois et se bloque après 3 essais.
3. **Session** : cookie `Secure`, `HttpOnly` et `SameSite=Strict`. Elle expire après 10 minutes d'inactivité,
   ou 10 heures au plus.

Les essais sont freinés : au cinquième pour un même nom et une même adresse, il faut attendre une minute, puis
le double à chaque nouvel échec, jusqu'à une heure. Un seuil plus haut s'applique à chaque nom et à chaque
adresse. Un compte inexistant est traité comme un vrai, pour ne pas révéler les noms valables.

## Droits

Deux modèles séparés, dans `internal/access` :

- les **rôles** disent ce qu'une personne administre dans le bastion ;
- les **autorisations** disent quelle cible elle atteint, quand, et avec quelles fonctions.

Tout est refusé par défaut. Les droits de plusieurs autorisations ne s'additionnent pas : une session s'ouvre
au titre d'une seule. Détail : [utilisateurs et rôles](docs/administration/users-and-roles.md).

## Journal et enregistrements

- **Journal d'audit.** Chaque ligne contient l'empreinte SHA-256 de la précédente. La base refuse de modifier
  ou d'effacer une ligne. Chaque ligne part aussi en JSON dans journald, d'où elle peut rejoindre un
  collecteur distant, soit par journald, soit par l'envoi intégré vers un collecteur syslog (TCP chiffré par
  TLS, certificat du collecteur épinglé en option), réglable dans les paramètres. Détail : [journaux](docs/administration/logs.md).
- **Enregistrements.** Chiffrés par blocs numérotés (XChaCha20-Poly1305) : un bloc modifié, déplacé ou manquant
  est détecté. L'empreinte du fichier est inscrite au journal. La sortie est enregistrée, jamais les frappes.

## Base de données

SQLite, tables `STRICT`, mode WAL. Le schéma est versionné par `PRAGMA user_version` (26 aujourd'hui). La
migration est automatique au démarrage et ne fait qu'ajouter. Il n'y a pas de migration inverse : revenir en
arrière, c'est restaurer une sauvegarde.

## Organisation du code

Le dépôt suit l'usage de Go : `cmd/` pour le programme, `internal/` pour les paquets privés.

| Dossier | Rôle |
| --- | --- |
| `cmd/bastion` | Point d'entrée : services et commandes d'administration |
| `internal/portal` | Interface web, administration, relais vers la passerelle |
| `internal/gateway` | Ouverture, relais, enregistrement et surveillance des sessions |
| `internal/access` | Rôles, autorisations et contrôle d'accès |
| `internal/auth` | Mots de passe, sessions du portail, freinage des essais |
| `internal/fido`, `internal/ldapauth` | Clés FIDO2, annuaires AD et LDAP |
| `internal/courriel` | Envoi des codes et des avis par e-mail, toujours chiffré |
| `internal/vault` | Chiffrement des secrets et des enregistrements |
| `internal/rotation` | Changement du mot de passe d'une cible SSH, avec vérification et retour arrière |
| `internal/coffre` | Lecture d'un mot de passe dans TeamPass, par son API, pour la passerelle seule |
| `internal/echange` | Échange de clés obtenu en TLS et en SSH : hybride post-quantique ou non |
| `internal/audit` | Journal chaîné |
| `internal/rfb`, `internal/ssh` | Protocoles VNC et SSH vers les cibles |
| `internal/chemin` | Noms et chemins des transferts de fichiers : seuls les chemins relatifs au dossier autorisé passent |
| `internal/webproxy`, `internal/confiance` | Console web : TLS épinglé, empreintes de confiance |
| `internal/fond` | Image de la page de connexion : contrôle, réduction et réencodage, dans le portail |
| `internal/db` | Schéma et migrations |
| `internal/sdnotify` | Dialogue avec systemd, chien de garde |
| `deploy` | Unités systemd, pare-feu, scripts d'exploitation |
| `outils` | Construction reproductible d'une version |
| `test` | Parcours complet dans un navigateur, endurance, environnement d'essai |

## Dépendances

| Composant | Usage | Licence |
| --- | --- | --- |
| [Go](https://go.dev) et [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) | Langage, TLS, SSH, chiffrement | BSD-3-Clause |
| [golang.org/x/image](https://pkg.go.dev/golang.org/x/image) | Image de la page de connexion : lecture du WebP, réduction | BSD-3-Clause |
| [modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite) | Base de données, sans bibliothèque système | BSD-3-Clause |
| [pkg/sftp](https://github.com/pkg/sftp) | Transferts de fichiers vers les cibles SSH, dans la passerelle | BSD-2-Clause |
| [coder/websocket](https://github.com/coder/websocket) | Flux des sessions | ISC |
| [go-ldap/ldap](https://github.com/go-ldap/ldap) | Annuaires | MIT |
| [go-webauthn/webauthn](https://github.com/go-webauthn/webauthn) | Clés FIDO2 | BSD-3-Clause |
| [pquerna/otp](https://github.com/pquerna/otp) | Codes TOTP | Apache-2.0 |
| [noVNC](https://github.com/novnc/noVNC), [xterm.js](https://github.com/xtermjs/xterm.js) | Écran et terminal dans le navigateur | MPL-2.0, MIT |
| [Inter](https://github.com/rsms/inter), [IBM Plex Mono](https://github.com/IBM/plex) | Polices de l'interface, servies par le portail | OFL-1.1 |
| [Lucide](https://github.com/lucide-icons/lucide) | Icônes de l'interface, servies par le portail | ISC, et MIT pour celles venues de Feather |

Les versions exactes sont figées dans `go.mod`. Chaque archive publiée contient l'inventaire complet
(`COMPOSANTS.txt`) et le texte des licences.
